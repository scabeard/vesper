"""
Vesper ESP Red Team Toolkit Core
Standard penetration-testing tools that operate against REAL hosts on the
lab network (unlike the VM-internal tools, which run inside the Vesper VM).

Pure standard library only - this module is designed to be copied onto a
bare lab machine with nothing but Python 3 installed.

Tools: host discovery, port scanner + banner grabber, hash cracker,
HTTP directory brute-forcer, netcat-style relay.
"""

import hashlib
import ipaddress
import socket
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


# Common TCP services, mirroring vm_network_scanner.asm's service table
COMMON_SERVICES: Dict[int, str] = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
    80: 'http', 110: 'pop3', 139: 'netbios', 143: 'imap',
    443: 'https', 445: 'smb', 993: 'imaps', 995: 'pop3s',
    1433: 'mssql', 1521: 'oracle', 3306: 'mysql', 3389: 'rdp',
    5432: 'postgres', 5900: 'vnc', 6379: 'redis', 8080: 'http-alt',
    8443: 'https-alt', 27017: 'mongodb',
}

DEFAULT_SCAN_PORTS: Tuple[int, ...] = tuple(sorted(COMMON_SERVICES))

HTTP_PROBE_PORTS = {80, 8080, 8000, 8008, 8888, 443, 8443}


def parse_ports(spec: str) -> List[int]:
    """Parse a port specification like '22,80,8000-8100' into a sorted list."""
    ports = set()
    for part in spec.split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            lo, hi = part.split('-', 1)
            ports.update(range(int(lo), int(hi) + 1))
        else:
            ports.add(int(part))
    for p in ports:
        if not 1 <= p <= 65535:
            raise ValueError(f"Port out of range: {p}")
    return sorted(ports)


@dataclass
class PortResult:
    """Result of probing a single TCP port"""
    port: int
    state: str                    # 'open' or 'closed'
    service: str = 'unknown'
    banner: str = ''
    latency_ms: float = 0.0


@dataclass
class ScanResult:
    """Aggregate result of a host scan"""
    host: str
    results: List[PortResult] = field(default_factory=list)
    duration_s: float = 0.0

    @property
    def open_ports(self) -> List[PortResult]:
        return [r for r in self.results if r.state == 'open']


class PortScanner:
    """Threaded TCP-connect port scanner with banner grabbing.

    Connect scanning needs no root privileges and works through any
    firewall that would pass a real connection, which makes it the right
    tool for a lab exercise.
    """

    def __init__(self, timeout: float = 1.0, threads: int = 100):
        self.timeout = timeout
        self.threads = threads

    def _grab_banner(self, sock: socket.socket, port: int) -> str:
        """Best-effort banner grab. HTTP ports need a probe first."""
        try:
            if port in HTTP_PROBE_PORTS:
                sock.sendall(b'HEAD / HTTP/1.0\r\nHost: x\r\n\r\n')
            sock.settimeout(self.timeout)
            data = sock.recv(256)
            return data.decode('utf-8', errors='replace').strip()[:120]
        except (socket.timeout, ConnectionError, OSError):
            return ''

    def scan_port(self, host: str, port: int,
                  grab_banner: bool = True) -> PortResult:
        """Probe a single port on a host."""
        start = time.monotonic()
        try:
            with socket.create_connection((host, port),
                                          timeout=self.timeout) as sock:
                latency = (time.monotonic() - start) * 1000.0
                banner = self._grab_banner(sock, port) if grab_banner else ''
                return PortResult(
                    port=port, state='open',
                    service=COMMON_SERVICES.get(port, 'unknown'),
                    banner=banner, latency_ms=latency)
        except (ConnectionRefusedError, socket.timeout, OSError):
            return PortResult(
                port=port, state='closed',
                service=COMMON_SERVICES.get(port, 'unknown'))

    def scan(self, host: str,
             ports: Optional[Sequence[int]] = None,
             grab_banners: bool = True) -> ScanResult:
        """Scan a host across the given ports (default: common services)."""
        port_list = list(ports) if ports else list(DEFAULT_SCAN_PORTS)
        start = time.monotonic()
        results: List[PortResult] = []
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(self.scan_port, host, p, grab_banners): p
                       for p in port_list}
            for fut in as_completed(futures):
                results.append(fut.result())
        results.sort(key=lambda r: r.port)
        return ScanResult(host=host, results=results,
                          duration_s=time.monotonic() - start)



@dataclass
class HostResult:
    """A live host discovered during a sweep"""
    host: str
    open_probe_ports: List[int] = field(default_factory=list)


class HostDiscovery:
    """TCP-connect host discovery (no raw sockets / root required).

    A host is considered alive if it accepts a connection on any of the
    probe ports. This is slower than ICMP but works in locked-down labs
    where ping is filtered and never needs elevated privileges.
    """

    MAX_HOSTS = 4096  # safety guard against scanning a /8 by accident

    def __init__(self, timeout: float = 0.5, threads: int = 200,
                 probe_ports: Sequence[int] = (22, 80, 443, 445, 3389)):
        self.timeout = timeout
        self.threads = threads
        self.probe_ports = list(probe_ports)

    @staticmethod
    def expand_network(network: str) -> List[str]:
        """Expand a CIDR ('10.0.0.0/24') or single host into a host list."""
        net = ipaddress.ip_network(network, strict=False)
        hosts = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
        if len(hosts) > HostDiscovery.MAX_HOSTS:
            raise ValueError(
                f"Network {network} has {len(hosts)} hosts "
                f"(max {HostDiscovery.MAX_HOSTS})")
        return hosts

    def _probe(self, host: str) -> Optional[HostResult]:
        open_ports = []
        for port in self.probe_ports:
            try:
                with socket.create_connection((host, port),
                                              timeout=self.timeout):
                    open_ports.append(port)
            except (ConnectionRefusedError, socket.timeout, OSError):
                continue
        if open_ports:
            return HostResult(host=host, open_probe_ports=open_ports)
        return None

    def sweep(self, network: str) -> List[HostResult]:
        """Sweep a CIDR range and return the live hosts."""
        hosts = self.expand_network(network)
        alive: List[HostResult] = []
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            for result in pool.map(self._probe, hosts):
                if result:
                    alive.append(result)
        alive.sort(key=lambda h: tuple(int(o) for o in h.host.split('.')))
        return alive


@dataclass
class CrackResult:
    """Result of a dictionary attack against a hash"""
    found: bool
    plaintext: Optional[str] = None
    algorithm: str = ''
    attempts: int = 0
    duration_s: float = 0.0
    error: Optional[str] = None


class HashCracker:
    """Dictionary-attack hash cracker (john/hashcat-lite).

    Supports md5, sha1, sha256, sha512 and ntlm (when the platform
    OpenSSL still provides MD4). The algorithm is auto-identified from
    the hash length when not specified.
    """

    LENGTH_TO_ALGS = {32: ('md5', 'ntlm'), 40: ('sha1',),
                      64: ('sha256',), 128: ('sha512',)}
    SUPPORTED = ('md5', 'sha1', 'sha256', 'sha512', 'ntlm')

    @classmethod
    def identify(cls, hash_value: str) -> List[str]:
        """Return candidate algorithms for a hex hash string."""
        h = hash_value.strip().lower()
        if not all(c in '0123456789abcdef' for c in h):
            return []
        return list(cls.LENGTH_TO_ALGS.get(len(h), ()))

    @staticmethod
    def _digest(password: str, algorithm: str) -> Optional[str]:
        try:
            if algorithm == 'ntlm':
                # NTLM = MD4 of the UTF-16-LE password
                md4 = hashlib.new('md4')
                md4.update(password.encode('utf-16-le'))
                return md4.hexdigest()
            return hashlib.new(algorithm, password.encode()).hexdigest()
        except (ValueError, TypeError):
            return None  # algorithm unavailable on this platform

    def crack(self, hash_value: str,
              wordlist: Iterable[str],
              algorithm: Optional[str] = None) -> CrackResult:
        """Try each word in the wordlist against the target hash."""
        target = hash_value.strip().lower()
        if algorithm:
            algorithms = [algorithm]
        else:
            algorithms = self.identify(target)
        if not algorithms:
            return CrackResult(
                found=False,
                error=f"Cannot identify hash type (length "
                      f"{len(target)}); specify --algorithm")

        start = time.monotonic()
        attempts = 0
        for word in wordlist:
            word = word.rstrip('\r\n')
            if not word:
                continue
            attempts += 1
            for alg in algorithms:
                digest = self._digest(word, alg)
                if digest is not None and digest == target:
                    return CrackResult(
                        found=True, plaintext=word, algorithm=alg,
                        attempts=attempts,
                        duration_s=time.monotonic() - start)
        return CrackResult(found=False, algorithm='/'.join(algorithms),
                           attempts=attempts,
                           duration_s=time.monotonic() - start)

    def crack_file(self, hash_value: str, wordlist_path: str,
                   algorithm: Optional[str] = None) -> CrackResult:
        """Crack using a wordlist file on disk."""
        try:
            with open(wordlist_path, 'r', errors='replace') as f:
                return self.crack(hash_value, f, algorithm)
        except OSError as e:
            return CrackResult(found=False,
                               error=f"Cannot read wordlist: {e}")


@dataclass
class DirFinding:
    """A discovered path on a web server"""
    url: str
    status: int
    size: int


class DirBuster:
    """HTTP directory/file brute-forcer (gobuster-lite).

    Interesting statuses: 2xx (found), 301/302/307 (redirect - often a
    directory), 401/403 (exists but protected). 404s are suppressed.
    """

    INTERESTING = {200, 201, 204, 301, 302, 307, 401, 403}

    def __init__(self, timeout: float = 5.0, threads: int = 20,
                 user_agent: str = 'VesperToolkit/1.0'):
        self.timeout = timeout
        self.threads = threads
        self.user_agent = user_agent

    def _probe(self, url: str) -> Optional[DirFinding]:
        req = urllib.request.Request(
            url, headers={'User-Agent': self.user_agent})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                return DirFinding(url=url, status=resp.status,
                                  size=len(body))
        except urllib.error.HTTPError as e:
            if e.code in self.INTERESTING:
                try:
                    size = len(e.read())
                except OSError:
                    size = 0
                return DirFinding(url=url, status=e.code, size=size)
            return None
        except (urllib.error.URLError, OSError, ValueError):
            return None

    def bust(self, base_url: str,
             words: Iterable[str],
             extensions: Sequence[str] = ('',)) -> List[DirFinding]:
        """Brute-force paths under base_url using the given wordlist.

        Each word is tried with every extension (e.g. 'admin' + '.php').
        """
        base = base_url.rstrip('/')
        urls = []
        for word in words:
            word = word.strip().strip('/')
            if not word or word.startswith('#'):
                continue
            for ext in extensions:
                urls.append(f"{base}/{word}{ext}")

        findings: List[DirFinding] = []
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            for result in pool.map(self._probe, urls):
                if result:
                    findings.append(result)
        findings.sort(key=lambda f: (f.status, f.url))
        return findings

    def bust_file(self, base_url: str, wordlist_path: str,
                  extensions: Sequence[str] = ('',)) -> List[DirFinding]:
        """Brute-force using a wordlist file on disk."""
        with open(wordlist_path, 'r', errors='replace') as f:
            return self.bust(base_url, f, extensions)


class NetRelay:
    """Netcat-style one-shot file transfer and echo relay.

    Intentionally simple and dependency-free: serve_file() hands a file
    to the first client that connects; fetch_file() retrieves it. The
    echo pair is handy for verifying connectivity through a firewall
    rule set during an exercise.
    """

    BUFFER = 65536

    @staticmethod
    def serve_file(path: str, host: str, port: int,
                   timeout: float = 60.0) -> int:
        """Listen once and send the file to the first connecting client.

        Returns the number of bytes sent.
        """
        with open(path, 'rb') as f:
            data = f.read()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((host, port))
            srv.listen(1)
            srv.settimeout(timeout)
            conn, _addr = srv.accept()
            with conn:
                conn.sendall(len(data).to_bytes(8, 'big') + data)
        return len(data)

    @staticmethod
    def fetch_file(host: str, port: int, out_path: str,
                   timeout: float = 30.0, retries: int = 5) -> int:
        """Connect to a serve_file() listener and save what it sends.

        Retries the initial connection so the fetcher can be started
        before the listener is ready. Returns bytes received.
        """
        sock = None
        last_error: Optional[Exception] = None
        for _ in range(max(1, retries)):
            try:
                sock = socket.create_connection((host, port),
                                                timeout=timeout)
                break
            except (ConnectionRefusedError, socket.timeout, OSError) as e:
                last_error = e
                time.sleep(0.2)
        if sock is None:
            raise ConnectionError(
                f"Could not connect to {host}:{port}: {last_error}")
        with sock:
            header = b''
            while len(header) < 8:
                chunk = sock.recv(8 - len(header))
                if not chunk:
                    raise ConnectionError("Peer closed before header")
                header += chunk
            expected = int.from_bytes(header, 'big')
            received = bytearray()
            while len(received) < expected:
                chunk = sock.recv(min(NetRelay.BUFFER,
                                      expected - len(received)))
                if not chunk:
                    break
                received.extend(chunk)
        with open(out_path, 'wb') as f:
            f.write(received)
        return len(received)

    @staticmethod
    def echo_server(host: str, port: int, timeout: float = 60.0) -> str:
        """Listen once, echo back whatever arrives; return it as text."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((host, port))
            srv.listen(1)
            srv.settimeout(timeout)
            conn, _addr = srv.accept()
            with conn:
                data = conn.recv(NetRelay.BUFFER)
                conn.sendall(data)
        return data.decode('utf-8', errors='replace')

    @staticmethod
    def echo_client(host: str, port: int, message: str,
                    timeout: float = 10.0) -> str:
        """Send a message to the echo server and return the reply."""
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(message.encode())
            return sock.recv(NetRelay.BUFFER).decode(
                'utf-8', errors='replace')
