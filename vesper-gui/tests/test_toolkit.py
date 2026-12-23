"""
Unit tests for the Vesper ESP Red/Blue Lab Toolkit core modules
Run with: python3 -m unittest discover -s tests -v
"""

import hashlib
import http.server
import io
import contextlib
import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from core.redteam import (DirBuster, HashCracker, HostDiscovery, NetRelay,
                          PortScanner, parse_ports)
from core.blueteam import (ArtifactScanner, FileIntegrityMonitor,
                           LogAnalyzer, SystemSnapshot)
from core.binder import VesperBinder, BindMethod
from core.crypter import VesperCrypter, EncryptionAlgorithm
import vesper_toolkit


def free_port() -> int:
    """Return an ephemeral TCP port that is currently free."""
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class BannerServer:
    """Minimal TCP server that greets clients with a banner."""

    def __init__(self, banner: bytes = b'SSH-2.0-TestServer\r\n'):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.banner = banner
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        try:
            while True:
                conn, _ = self.sock.accept()
                try:
                    conn.sendall(self.banner)
                    conn.recv(64)
                except OSError:
                    pass
                finally:
                    conn.close()
        except OSError:
            pass

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.sock.close()


class TestPortParsing(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(parse_ports('22,80,8000-8002'),
                         [22, 80, 8000, 8001, 8002])

    def test_parse_ports_rejects_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_ports('0')
        with self.assertRaises(ValueError):
            parse_ports('70000')


class TestPortScanner(unittest.TestCase):
    def test_open_port_detected_with_banner(self):
        with BannerServer() as server:
            result = PortScanner(timeout=2.0).scan(
                '127.0.0.1', [server.port])
            self.assertEqual(len(result.open_ports), 1)
            hit = result.open_ports[0]
            self.assertEqual(hit.port, server.port)
            self.assertIn('SSH-2.0-TestServer', hit.banner)

    def test_closed_port_reported_closed(self):
        closed = free_port()
        result = PortScanner(timeout=0.5).scan(
            '127.0.0.1', [closed], grab_banners=False)
        self.assertEqual(result.open_ports, [])
        self.assertEqual(result.results[0].state, 'closed')


class TestHostDiscovery(unittest.TestCase):
    def test_expand_network(self):
        hosts = HostDiscovery.expand_network('192.168.1.0/30')
        self.assertEqual(hosts, ['192.168.1.1', '192.168.1.2'])

    def test_expand_network_guard(self):
        with self.assertRaises(ValueError):
            HostDiscovery.expand_network('10.0.0.0/8')

    def test_sweep_finds_live_host(self):
        with BannerServer() as server:
            disco = HostDiscovery(timeout=1.0,
                                  probe_ports=[server.port])
            alive = disco.sweep('127.0.0.1/32')
            self.assertEqual(len(alive), 1)
            self.assertEqual(alive[0].host, '127.0.0.1')
            self.assertIn(server.port, alive[0].open_probe_ports)


class TestHashCracker(unittest.TestCase):
    WORDS = ['letmein', 'password', 'hunter2', 'dragon']

    def test_identify_by_length(self):
        self.assertEqual(HashCracker.identify('a' * 32), ['md5', 'ntlm'])
        self.assertEqual(HashCracker.identify('a' * 40), ['sha1'])
        self.assertEqual(HashCracker.identify('a' * 64), ['sha256'])
        self.assertEqual(HashCracker.identify('zz'), [])

    def test_crack_sha256(self):
        target = hashlib.sha256(b'hunter2').hexdigest()
        result = HashCracker().crack(target, self.WORDS)
        self.assertTrue(result.found)
        self.assertEqual(result.plaintext, 'hunter2')
        self.assertEqual(result.algorithm, 'sha256')
        self.assertEqual(result.attempts, 3)

    def test_crack_md5_known_vector(self):
        # md5('password') - the canonical lab hash
        result = HashCracker().crack(
            '5f4dcc3b5aa765d61d8327deb882cf99', self.WORDS,
            algorithm='md5')
        self.assertTrue(result.found)
        self.assertEqual(result.plaintext, 'password')

    def test_not_found(self):
        target = hashlib.sha1(b'not-in-wordlist').hexdigest()
        result = HashCracker().crack(target, self.WORDS)
        self.assertFalse(result.found)
        self.assertEqual(result.attempts, len(self.WORDS))

    def test_unidentifiable_hash_errors(self):
        result = HashCracker().crack('xyz', self.WORDS)
        self.assertFalse(result.found)
        self.assertIsNotNone(result.error)


class TestPolymorphicRoundTrip(unittest.TestCase):
    """Regression: polymorphic encrypts must decrypt back to the original
    and the VSPOLY marker must be visible in the ciphertext (artifact)."""

    PAYLOAD = b'polymorphic lab payload' * 8

    def test_polymorphic_roundtrip_and_marker(self):
        for alg in EncryptionAlgorithm:
            with self.subTest(algorithm=alg.value):
                crypter = VesperCrypter()
                key = crypter.generate_key(alg)
                enc = crypter.crypt(self.PAYLOAD, key, alg,
                                    polymorphic=True)
                self.assertTrue(enc.success, enc.error)
                self.assertTrue(enc.data.startswith(b'VSPOLY'))
                dec = crypter.crypt(enc.data, key, alg, decrypt=True)
                self.assertTrue(dec.success, dec.error)
                self.assertEqual(dec.data, self.PAYLOAD)


class _LabHandler(http.server.BaseHTTPRequestHandler):
    """Serves /admin (200) and /secret.txt (403); everything else 404."""

    def do_GET(self):
        if self.path == '/admin':
            body = b'admin panel'
            self.send_response(200)
        elif self.path == '/secret.txt':
            body = b'forbidden'
            self.send_response(403)
        else:
            body = b'nope'
            self.send_response(404)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass  # keep test output clean


class TestDirBuster(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(
            ('127.0.0.1', 0), _LabHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_bust_finds_interesting_paths(self):
        findings = DirBuster(timeout=2.0).bust(
            f'http://127.0.0.1:{self.port}/',
            ['admin', 'definitely-not-here', 'secret'],
            extensions=['', '.txt'])
        by_url = {f.url: f.status for f in findings}
        self.assertEqual(by_url.get(f'http://127.0.0.1:{self.port}/admin'),
                         200)
        self.assertEqual(
            by_url.get(f'http://127.0.0.1:{self.port}/secret.txt'), 403)
        # 404s are suppressed
        self.assertNotIn(
            f'http://127.0.0.1:{self.port}/definitely-not-here', by_url)


class TestNetRelay(unittest.TestCase):
    PAYLOAD = b'Vesper relay test payload' * 500  # ~12KB, multi-chunk

    def test_file_transfer_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, 'in.bin')
            dst = os.path.join(tmp, 'out.bin')
            with open(src, 'wb') as f:
                f.write(self.PAYLOAD)
            port = free_port()
            server = threading.Thread(
                target=NetRelay.serve_file,
                args=(src, '127.0.0.1', port), daemon=True)
            server.start()
            received = NetRelay.fetch_file('127.0.0.1', port, dst)
            server.join(timeout=5)
            self.assertEqual(received, len(self.PAYLOAD))
            with open(dst, 'rb') as f:
                self.assertEqual(f.read(), self.PAYLOAD)

    def test_echo_pair(self):
        port = free_port()
        server = threading.Thread(
            target=NetRelay.echo_server,
            args=('127.0.0.1', port), daemon=True)
        server.start()
        reply = NetRelay.echo_client('127.0.0.1', port, 'ping-vesper')
        server.join(timeout=5)
        self.assertEqual(reply, 'ping-vesper')


class TestFileIntegrityMonitor(unittest.TestCase):
    def test_baseline_and_check_detects_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            keep = os.path.join(tmp, 'keep.txt')
            mod = os.path.join(tmp, 'modify.txt')
            rem = os.path.join(tmp, 'remove.txt')
            for path in (keep, mod, rem):
                with open(path, 'w') as f:
                    f.write('original')

            fim = FileIntegrityMonitor()
            baseline = fim.baseline(tmp)
            self.assertEqual(len(baseline['files']), 3)

            with open(mod, 'w') as f:
                f.write('tampered')
            os.remove(rem)
            with open(os.path.join(tmp, 'added.txt'), 'w') as f:
                f.write('new file')

            result = fim.check(tmp, baseline)
            self.assertEqual(result.added, ['added.txt'])
            self.assertEqual(result.removed, ['remove.txt'])
            self.assertEqual(result.modified, ['modify.txt'])
            self.assertEqual(result.unchanged, 1)

    def test_baseline_roundtrip_via_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'watch')
            os.mkdir(target)
            with open(os.path.join(target, 'a.txt'), 'w') as f:
                f.write('data')
            fim = FileIntegrityMonitor()
            baseline_path = os.path.join(tmp, 'baseline.json')
            fim.baseline(target, baseline_path)
            result = fim.check(target, baseline_path)
            self.assertEqual(result.unchanged, 1)
            self.assertEqual(result.modified, [])


class TestLogAnalyzer(unittest.TestCase):
    AUTH_LOG = (
        "Dec 13 10:00:01 lab sshd[101]: Failed password for invalid user "
        "admin from 10.0.0.5 port 51234 ssh2\n"
        "Dec 13 10:00:02 lab sshd[101]: Failed password for root from "
        "10.0.0.5 port 51235 ssh2\n"
        "Dec 13 10:00:03 lab sshd[101]: Failed password for root from "
        "10.0.0.5 port 51236 ssh2\n"
        "Dec 13 10:00:04 lab sshd[101]: Failed password for root from "
        "10.0.0.5 port 51237 ssh2\n"
        "Dec 13 10:00:05 lab sshd[101]: Failed password for root from "
        "10.0.0.5 port 51238 ssh2\n"
        "Dec 13 10:00:06 lab sshd[101]: Failed password for root from "
        "10.0.0.5 port 51239 ssh2\n"
        "Dec 13 10:00:07 lab sshd[102]: Failed password for ubuntu from "
        "10.0.0.9 port 40000 ssh2\n"
        "Dec 13 10:01:00 lab sshd[103]: Accepted password for student "
        "from 10.0.0.50 port 33334 ssh2\n"
    )

    ACCESS_LOG = (
        '10.0.0.7 - - [13/Dec/2025:10:00:01 +0000] '
        '"GET /admin HTTP/1.1" 404 512\n' * 12 +
        '10.0.0.7 - - [13/Dec/2025:10:00:02 +0000] '
        '"GET / HTTP/1.1" 200 1024\n'
        '10.0.0.8 - - [13/Dec/2025:10:00:03 +0000] '
        '"GET /index.html HTTP/1.1" 200 2048\n'
    )

    def _write_tmp(self, content: str) -> str:
        fd, path = tempfile.mkstemp()
        with os.fdopen(fd, 'w') as f:
            f.write(content)
        self.addCleanup(os.remove, path)
        return path

    def test_auth_log_brute_force_detected(self):
        report = LogAnalyzer().analyze_auth(self._write_tmp(self.AUTH_LOG))
        self.assertEqual(report.total_failed, 7)
        self.assertEqual(report.total_accepted, 1)
        self.assertEqual(report.failed_by_ip['10.0.0.5'], 6)
        self.assertEqual(report.brute_force_ips, ['10.0.0.5'])
        self.assertIn(('student', '10.0.0.50'), report.accepted_logins)

    def test_access_log_scanner_detected(self):
        report = LogAnalyzer().analyze_access(
            self._write_tmp(self.ACCESS_LOG))
        self.assertEqual(report.total_requests, 14)
        self.assertEqual(report.status_histogram.get(404), 12)
        self.assertEqual(report.status_histogram.get(200), 2)
        self.assertEqual(report.scanner_suspects, ['10.0.0.7'])
        self.assertEqual(report.top_ips[0][0], '10.0.0.7')


class TestArtifactScanner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def _make_bound_file(self) -> str:
        carrier = os.path.join(self.root, 'carrier.bin')
        payload = os.path.join(self.root, 'payload.bin')
        bound = os.path.join(self.root, 'bound.bin')
        with open(carrier, 'wb') as f:
            f.write(b'CARRIER' * 100)
        with open(payload, 'wb') as f:
            f.write(b'PAYLOAD' * 10)
        result = VesperBinder().bind(carrier, payload, bound,
                                     BindMethod.APPEND)
        self.assertTrue(result.success, result.error)
        return bound

    def _make_poly_file(self) -> str:
        crypter = VesperCrypter()
        key = crypter.generate_key(EncryptionAlgorithm.XOR_ROT)
        result = crypter.crypt(b'secret payload bytes', key,
                               EncryptionAlgorithm.XOR_ROT,
                               polymorphic=True)
        self.assertTrue(result.success, result.error)
        path = os.path.join(self.root, 'crypted.bin')
        with open(path, 'wb') as f:
            f.write(result.data)
        return path

    def test_detects_red_team_artifacts(self):
        bound = self._make_bound_file()
        poly = self._make_poly_file()
        with open(os.path.join(self.root, 'clean.txt'), 'w') as f:
            f.write('perfectly innocent file')

        matches = ArtifactScanner().scan(self.root)
        by_path = {}
        for m in matches:
            by_path.setdefault(m.path, set()).add(m.rule)
        self.assertIn('vesper_binder_trailer', by_path.get(bound, set()))
        self.assertIn('vesper_polymorphic_header',
                      by_path.get(poly, set()))
        clean = os.path.join(self.root, 'clean.txt')
        self.assertNotIn(clean, by_path)

    def test_clean_directory_yields_nothing(self):
        with open(os.path.join(self.root, 'notes.txt'), 'w') as f:
            f.write('lab notes, nothing to see here')
        self.assertEqual(ArtifactScanner().scan(self.root), [])

    def test_custom_hex_rule(self):
        target = os.path.join(self.root, 'marker.bin')
        with open(target, 'wb') as f:
            f.write(os.urandom(64) + b'MARKER' + os.urandom(64))
        rule = ArtifactScanner.rule_from_hex('marker', '4d41524b4552')
        matches = ArtifactScanner(extra_rules=[rule]).scan(self.root)
        self.assertTrue(any(m.rule == 'marker' and m.path == target
                            for m in matches))


class TestSystemSnapshot(unittest.TestCase):
    def test_listening_sockets_sees_test_listener(self):
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        try:
            ports = {l.port for l in SystemSnapshot().listening_sockets()}
            self.assertIn(port, ports)
        finally:
            sock.close()

    def test_unexpected_listeners(self):
        snap = SystemSnapshot()
        expected = [22, 80, 443]
        for l in snap.unexpected_listeners(expected):
            self.assertNotIn(l.port, expected)

    def test_processes_includes_self(self):
        pids = {pid for pid, _name in SystemSnapshot.processes()}
        self.assertIn(os.getpid(), pids)


class TestCliDispatcher(unittest.TestCase):
    """CLI-level regression tests: the argparse handlers in vesper_toolkit.py
    are thin, but they are what students actually run on the lab machine, so
    a formatting slip there (not in the cores) must fail the suite."""

    def _run_cli(self, argv: list) -> tuple:
        args = vesper_toolkit.build_parser().parse_args(argv)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = args.func(args)
        return rc, buf.getvalue()

    def test_sweep_prints_live_host_without_crashing(self):
        # Regression: cmd_sweep used to format the HostResult dataclass
        # instead of host.host and crashed with TypeError on any live host.
        with BannerServer() as server:
            rc, out = self._run_cli(
                ['sweep', '127.0.0.1/32', '--probe-ports', str(server.port),
                 '--timeout', '1'])
        self.assertEqual(rc, 0)
        self.assertIn('127.0.0.1', out)
        self.assertIn('alive', out)
        self.assertIn('1 host(s) alive', out)

    def test_scan_cli_reports_open_port(self):
        with BannerServer() as server:
            rc, out = self._run_cli(
                ['scan', '127.0.0.1', '--ports', str(server.port),
                 '--timeout', '1'])
        self.assertEqual(rc, 0)
        self.assertIn(str(server.port), out)
        self.assertIn('SSH-2.0-TestServer', out)

    def test_scan_cli_returns_1_when_nothing_open(self):
        rc, out = self._run_cli(
            ['scan', '127.0.0.1', '--ports', str(free_port()),
             '--timeout', '0.5'])
        self.assertEqual(rc, 1)
        self.assertIn('0/1 ports open', out)


if __name__ == '__main__':
    unittest.main()
