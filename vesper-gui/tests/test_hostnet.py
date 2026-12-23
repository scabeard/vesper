"""
End-to-end tests for the host-backed network range (0xA6-0xA9).

Assembles a miniature in-memory web server, launches the REAL
vesper-esp-modular runtime, and performs real HTTP requests against the
VM - the served page exists only in the VM's 64KB memory.

Skips when the VM binary has not been built (run `make` in vesper-esp/).
Run with: python3 -m unittest discover -s tests -v
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core.assembler import (  # noqa: E402
    LOADER_ORIGIN, assemble, build_vsp_container)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
RUNTIME = os.path.join(REPO_ROOT, 'vesper-esp', 'build', 'vesper-esp-modular')

BODY = '<html><body>vesper in-memory ok</body></html>'
RESPONSE = (
    'HTTP/1.1 200 OK\r\n'
    'Content-Type: text/html\r\n'
    f'Content-Length: {len(BODY)}\r\n'
    'Connection: close\r\n'
    '\r\n' + BODY)


def _db_payload(text):
    """Render a response string as db items (CRLF as numeric bytes - the
    assembler has no escape sequences in quoted strings)."""
    parts = []
    for chunk in text.split('\r\n')[:-1]:  # every chunk ends with CRLF here
        if chunk:
            parts.append(f'"{chunk}"')
        parts.append('13, 10')
    # trailing body after the final CRLF
    tail = text.rsplit('\r\n', 1)[-1]
    parts.append(f'"{tail}"')
    return ', '.join(parts)


SERVER_SOURCE = f"""
socket_create v6, 0
mov v5, v6
socket_bind v5, {{port}}
jnz fail
mov v5, v6
socket_listen v5
jnz fail
serve_loop:
mov v5, v6
socket_accept v5
mov v2, v5
mov v3, 256
socket_recv v2, [reqbuf]
mov v2, v5
mov v3, {len(RESPONSE)}
socket_send v2, [response]
mov v2, v5
socket_close v2
jmp serve_loop
fail:
halt
reqbuf db 256 dup(0)
response db {_db_payload(RESPONSE)}
"""


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@unittest.skipUnless(os.path.exists(RUNTIME),
                     'vesper-esp-modular not built (run make in vesper-esp/)')
class TestHostBackedSockets(unittest.TestCase):
    """Real HTTP round-trips against the VM's in-memory web server."""

    def _start_server(self, source):
        result = assemble(source, origin=LOADER_ORIGIN)
        self.assertTrue(result.success, result.errors)
        tmp = tempfile.TemporaryDirectory()
        program = os.path.join(tmp.name, 'server.vspbin')
        with open(program, 'wb') as fh:
            fh.write(build_vsp_container(result.bytecode))
        proc = subprocess.Popen(
            [RUNTIME, program],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(self._stop, proc, tmp)
        return proc

    @staticmethod
    def _stop(proc, tmp):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if proc.stdout:
            proc.stdout.close()
        tmp.cleanup()

    def _wait_for_port(self, proc, port, timeout=10.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if proc.poll() is not None:
                self.fail(f'VM exited early with {proc.returncode}')
            try:
                with socket.create_connection(('127.0.0.1', port),
                                              timeout=0.5):
                    return
            except OSError:
                time.sleep(0.1)
        self.fail(f'server did not open port {port} in time')

    def test_in_memory_webserver_serves_real_http(self):
        port = _free_port()
        proc = self._start_server(SERVER_SOURCE.format(port=port))
        self._wait_for_port(proc, port)

        for attempt in (1, 2):  # second hit proves the accept loop recycles
            with urllib.request.urlopen(
                    f'http://127.0.0.1:{port}/', timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode()
            self.assertIn('vesper in-memory ok', body,
                          f'attempt {attempt}: unexpected page body')

    def test_bind_failure_returns_error(self):
        """Binding the same real port twice must fail the second bind."""
        port = _free_port()
        holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        holder.bind(('0.0.0.0', port))
        holder.listen(1)
        self.addCleanup(holder.close)

        # bind -> jnz fail -> halt: VM must exit 0 without serving
        proc = self._start_server(SERVER_SOURCE.format(port=port))
        rc = proc.wait(timeout=10)
        self.assertEqual(rc, 0)
        # the occupied port must NOT answer with our page
        with self.assertRaises(Exception):
            urllib.request.urlopen(f'http://127.0.0.1:{port}/x', timeout=2)


if __name__ == '__main__':
    unittest.main()
