"""
Vesper ESP Blue Team Toolkit Core
Defensive tools for the blue side of the lab exercise: file integrity
monitoring, log analysis, listening-port/process snapshots, and a
Vesper artifact hunter that detects files produced by the red side's
own Crypter and Binder (VSPOLY headers, VSPBIND trailers).

Pure standard library only - designed to run on a bare lab machine.
"""

import hashlib
import ipaddress
import json
import os
import re
import struct
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


# ----------------------------------------------------------------------
# File Integrity Monitor
# ----------------------------------------------------------------------

@dataclass
class FIMResult:
    """Difference between a baseline and the current filesystem state"""
    added: List[str] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)
    modified: List[str] = field(default_factory=list)
    unchanged: int = 0


class FileIntegrityMonitor:
    """SHA-256 file integrity monitor (tripwire-lite).

    baseline() snapshots every regular file under a root directory;
    check() compares the current state against that snapshot and
    reports added / removed / modified files.
    """

    CHUNK = 65536

    @classmethod
    def _hash_file(cls, path: str) -> str:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(cls.CHUNK)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    @classmethod
    def _walk(cls, root: str) -> Dict[str, Dict[str, Any]]:
        state: Dict[str, Dict[str, Any]] = {}
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                rel = os.path.relpath(full, root)
                try:
                    st = os.stat(full)
                    state[rel] = {
                        'sha256': cls._hash_file(full),
                        'size': st.st_size,
                    }
                except OSError:
                    continue  # unreadable file - skip, don't crash
        return state

    def baseline(self, root: str,
                 out_path: Optional[str] = None) -> Dict[str, Any]:
        """Build a baseline snapshot; optionally save it as JSON."""
        snapshot = {
            'tool': 'vesper-fim',
            'version': 1,
            'root': os.path.abspath(root),
            'created': time.strftime('%Y-%m-%d %H:%M:%S'),
            'files': self._walk(root),
        }
        if out_path:
            with open(out_path, 'w') as f:
                json.dump(snapshot, f, indent=2)
        return snapshot

    def check(self, root: str,
              baseline: Any) -> FIMResult:
        """Compare the current state of root against a baseline.

        `baseline` may be a snapshot dict or a path to a JSON baseline.
        """
        if isinstance(baseline, (str, os.PathLike)):
            with open(baseline, 'r') as f:
                baseline = json.load(f)
        old = baseline.get('files', {})
        new = self._walk(root)
        result = FIMResult()
        for path in sorted(set(old) | set(new)):
            if path not in old:
                result.added.append(path)
            elif path not in new:
                result.removed.append(path)
            elif old[path]['sha256'] != new[path]['sha256']:
                result.modified.append(path)
            else:
                result.unchanged += 1
        return result


# ----------------------------------------------------------------------
# Log Analyzer
# ----------------------------------------------------------------------

@dataclass
class AuthReport:
    """Findings from an SSH/auth log"""
    total_failed: int = 0
    total_accepted: int = 0
    failed_by_ip: Dict[str, int] = field(default_factory=dict)
    failed_by_user: Dict[str, int] = field(default_factory=dict)
    accepted_logins: List[Tuple[str, str]] = field(default_factory=list)
    brute_force_ips: List[str] = field(default_factory=list)


@dataclass
class WebReport:
    """Findings from a web access log"""
    total_requests: int = 0
    status_histogram: Dict[int, int] = field(default_factory=dict)
    top_ips: List[Tuple[str, int]] = field(default_factory=list)
    top_404_paths: List[Tuple[str, int]] = field(default_factory=list)
    scanner_suspects: List[str] = field(default_factory=list)


class LogAnalyzer:
    """Parses common Linux log formats and flags attacker behaviour."""

    # "Failed password for invalid user admin from 10.0.0.5 port 51234 ssh2"
    AUTH_FAIL_RE = re.compile(
        r'Failed password for (?:invalid user )?(\S+) from ([\d.]+)')
    # "Accepted password for root from 10.0.0.5 port 51234 ssh2"
    AUTH_OK_RE = re.compile(r'Accepted \S+ for (\S+) from ([\d.]+)')
    # Combined Log Format: 10.0.0.5 - - [..] "GET /admin HTTP/1.1" 404 512
    ACCESS_RE = re.compile(
        r'^([\d.]+)\s+\S+\s+\S+\s+\[[^\]]*\]\s+"\S+\s+(\S+)[^"]*"\s+(\d{3})')

    BRUTE_FORCE_THRESHOLD = 5    # failed logins from one IP
    SCAN_THRESHOLD = 10          # 404s from one IP

    def analyze_auth(self, path: str,
                     threshold: Optional[int] = None) -> AuthReport:
        """Analyze an auth.log-style file for brute-force activity."""
        cutoff = threshold or self.BRUTE_FORCE_THRESHOLD
        report = AuthReport()
        with open(path, 'r', errors='replace') as f:
            for line in f:
                m = self.AUTH_FAIL_RE.search(line)
                if m:
                    user, ip = m.groups()
                    report.total_failed += 1
                    report.failed_by_ip[ip] = \
                        report.failed_by_ip.get(ip, 0) + 1
                    report.failed_by_user[user] = \
                        report.failed_by_user.get(user, 0) + 1
                    continue
                m = self.AUTH_OK_RE.search(line)
                if m:
                    report.total_accepted += 1
                    report.accepted_logins.append(m.groups())
        report.brute_force_ips = sorted(
            ip for ip, n in report.failed_by_ip.items() if n >= cutoff)
        return report

    def analyze_access(self, path: str,
                       threshold: Optional[int] = None) -> WebReport:
        """Analyze a combined-format web access log."""
        cutoff = threshold or self.SCAN_THRESHOLD
        report = WebReport()
        status: Counter = Counter()
        ips: Counter = Counter()
        paths_404: Counter = Counter()
        notfound_by_ip: Counter = Counter()
        with open(path, 'r', errors='replace') as f:
            for line in f:
                m = self.ACCESS_RE.match(line)
                if not m:
                    continue
                ip, req_path, code = m.groups()
                code = int(code)
                report.total_requests += 1
                status[code] += 1
                ips[ip] += 1
                if code == 404:
                    paths_404[req_path] += 1
                    notfound_by_ip[ip] += 1
        report.status_histogram = dict(sorted(status.items()))
        report.top_ips = ips.most_common(10)
        report.top_404_paths = paths_404.most_common(10)
        report.scanner_suspects = sorted(
            ip for ip, n in notfound_by_ip.items() if n >= cutoff)
        return report


# ----------------------------------------------------------------------
# Vesper Artifact Hunter
# ----------------------------------------------------------------------

# Binder trailer layout, duplicated from core.binder so this module
# stays importable on a lab machine without the rest of the toolkit.
_BIND_MAGIC = b'VSPBIND1'
_BIND_TRAILER_SIZE = struct.calcsize('<8sB3xQQ32s')   # 60 bytes
_POLY_MAGIC = b'VSPOLY'          # Crypter polymorphic junk header


@dataclass
class ArtifactRule:
    """A detection rule: where to look and for what bytes"""
    name: str
    description: str
    pattern: bytes
    location: str = 'head'       # 'head', 'tail', or 'full'

    def matches(self, data_head: bytes, data_tail: bytes,
                full_data: Optional[bytes]) -> bool:
        if self.location == 'head':
            return data_head.startswith(self.pattern)
        if self.location == 'tail':
            return data_tail.endswith(self.pattern) or \
                self.pattern in data_tail
        # full scan (only performed when full_data was loaded)
        return full_data is not None and self.pattern in full_data


@dataclass
class ArtifactMatch:
    """A file that tripped a detection rule"""
    path: str
    rule: str
    description: str
    size: int


class ArtifactScanner:
    """Hunts a directory tree for artifacts of the red team's tooling.

    Ships with rules for the artifacts the Vesper Crypter and Binder
    actually produce (polymorphic headers, binder trailers), so the
    blue team can hunt the red team's real output. Extra custom
    byte-pattern rules can be added for the exercise.
    """

    FULL_SCAN_MAX = 64 * 1024 * 1024   # don't slurp files over 64MB
    EDGE_BYTES = 4096                  # head/tail window size

    DEFAULT_RULES = (
        ArtifactRule(
            name='vesper_binder_trailer',
            description='Vesper Binder output: VSPBIND1 metadata trailer '
                        '(file produced by the Binder tab / bind payload)',
            pattern=_BIND_MAGIC, location='tail'),
        ArtifactRule(
            name='vesper_polymorphic_header',
            description='Vesper Crypter output: VSPOLY polymorphic junk '
                        'header (encrypted payload with mutation header)',
            pattern=_POLY_MAGIC, location='head'),
    )

    def __init__(self, extra_rules: Optional[List[ArtifactRule]] = None):
        self.rules = list(self.DEFAULT_RULES) + list(extra_rules or [])

    @classmethod
    def rule_from_hex(cls, name: str, hex_pattern: str,
                      location: str = 'full') -> ArtifactRule:
        """Build a custom rule from a hex string like '5653504249'."""
        return ArtifactRule(
            name=name, description=f'Custom pattern {hex_pattern}',
            pattern=bytes.fromhex(hex_pattern), location=location)

    def _check_file(self, path: str) -> List[ArtifactMatch]:
        try:
            size = os.path.getsize(path)
            with open(path, 'rb') as f:
                head = f.read(self.EDGE_BYTES)
                if size > self.EDGE_BYTES:
                    f.seek(max(0, size - self.EDGE_BYTES))
                    tail = f.read(self.EDGE_BYTES)
                else:
                    tail = head
                needs_full = any(r.location == 'full' for r in self.rules)
                full = None
                if needs_full and size <= self.FULL_SCAN_MAX:
                    f.seek(0)
                    full = f.read()
        except OSError:
            return []
        matches = []
        for rule in self.rules:
            if rule.matches(head, tail, full):
                matches.append(ArtifactMatch(
                    path=path, rule=rule.name,
                    description=rule.description, size=size))
        return matches

    def scan(self, root: str) -> List[ArtifactMatch]:
        """Recursively scan a directory (or a single file) for artifacts."""
        targets: List[str] = []
        if os.path.isfile(root):
            targets.append(root)
        else:
            for dirpath, _dirnames, filenames in os.walk(root):
                for name in filenames:
                    targets.append(os.path.join(dirpath, name))
        matches: List[ArtifactMatch] = []
        for path in sorted(targets):
            matches.extend(self._check_file(path))
        return matches


# ----------------------------------------------------------------------
# System Snapshot (listening ports + processes)
# ----------------------------------------------------------------------

@dataclass
class Listener:
    """A TCP socket in LISTEN state"""
    address: str
    port: int


class SystemSnapshot:
    """Dependency-free system inventory via /proc (Linux).

    Flags listening sockets that are not in the expected set - the
    quickest way for the blue team to spot a red team listener.
    """

    @staticmethod
    def _parse_proc_net_tcp(path: str, v6: bool) -> List[Listener]:
        listeners = []
        try:
            with open(path, 'r') as f:
                lines = f.readlines()[1:]
        except OSError:
            return []
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or parts[3] != '0A':   # 0A = LISTEN
                continue
            hex_addr, hex_port = parts[1].rsplit(':', 1)
            port = int(hex_port, 16)
            if v6:
                # /proc/net/tcp6 stores the address as 4 little-endian
                # 32-bit words; reverse each word to get network order
                raw = bytes.fromhex(hex_addr)
                packed = b''.join(raw[i:i + 4][::-1]
                                  for i in range(0, 16, 4))
                address = str(ipaddress.IPv6Address(packed))
            else:
                octets = bytes.fromhex(hex_addr)
                address = '.'.join(str(b) for b in reversed(octets))
            listeners.append(Listener(address=address, port=port))
        return listeners

    def listening_sockets(self) -> List[Listener]:
        """All TCP listeners from /proc/net/tcp{,6} (no root needed)."""
        listeners = self._parse_proc_net_tcp('/proc/net/tcp', v6=False)
        listeners += self._parse_proc_net_tcp('/proc/net/tcp6', v6=True)
        listeners.sort(key=lambda l: l.port)
        return listeners

    def unexpected_listeners(self,
                             expected_ports: List[int]) -> List[Listener]:
        """Listeners whose port is not in the expected set."""
        return [l for l in self.listening_sockets()
                if l.port not in set(expected_ports)]

    @staticmethod
    def processes() -> List[Tuple[int, str]]:
        """(pid, name) for every process visible in /proc."""
        procs = []
        for entry in os.listdir('/proc'):
            if not entry.isdigit():
                continue
            try:
                with open(f'/proc/{entry}/comm', 'r') as f:
                    procs.append((int(entry), f.read().strip()))
            except OSError:
                continue
        procs.sort(key=lambda p: p[0])
        return procs

