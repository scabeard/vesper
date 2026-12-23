#!/usr/bin/env python3
"""
Vesper ESP Red/Blue Lab Toolkit - CLI dispatcher

Standard penetration-testing and blue-team tools for the lab exercise.
Pure standard library: copy this file plus src/core/ onto any lab
machine with Python 3 and it just runs.

Usage:
    python3 vesper_toolkit.py <command> [options]

Red team:      sweep, scan, crack, dirbust, serve, fetch, echo-listen,
               echo-send
Blue team:     fim-baseline, fim-check, log-auth, log-web, hunt,
               ports, procs
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                'src'))

from core.redteam import (DirBuster, HashCracker, HostDiscovery, NetRelay,
                          PortScanner, parse_ports)
from core.blueteam import (ArtifactScanner, FileIntegrityMonitor,
                           LogAnalyzer, SystemSnapshot)


# ----------------------------------------------------------------------
# Red team commands
# ----------------------------------------------------------------------

def cmd_sweep(args) -> int:
    print(f"[*] Sweeping {args.network} "
          f"(probe ports: {','.join(map(str, args.probe_ports))})...")
    disco = HostDiscovery(timeout=args.timeout,
                          probe_ports=args.probe_ports)
    alive = disco.sweep(args.network)
    for host in alive:
        ports = ','.join(map(str, host.open_probe_ports))
        print(f"[+] {host.host:<16} alive (open: {ports})")
    print(f"[*] {len(alive)} host(s) alive")
    return 0


def cmd_scan(args) -> int:
    ports = parse_ports(args.ports) if args.ports else None
    scanner = PortScanner(timeout=args.timeout)
    print(f"[*] Scanning {args.host} "
          f"({len(ports) if ports else 'common'} ports)...")
    result = scanner.scan(args.host, ports,
                          grab_banners=not args.no_banners)
    open_ports = result.open_ports
    for r in open_ports:
        line = f"[+] {r.port:<6} open  {r.service:<10} ({r.latency_ms:.0f}ms)"
        if r.banner:
            line += f"  | {r.banner}"
        print(line)
    print(f"[*] {len(open_ports)}/{len(result.results)} ports open "
          f"in {result.duration_s:.1f}s")
    return 0 if open_ports else 1


def cmd_crack(args) -> int:
    candidates = HashCracker.identify(args.hash)
    if not args.algorithm and candidates:
        print(f"[*] Hash looks like: {' or '.join(candidates)}")
    result = HashCracker().crack_file(args.hash, args.wordlist,
                                      args.algorithm)
    if result.error:
        print(f"[!] {result.error}")
        return 2
    if result.found:
        print(f"[+] CRACKED [{result.algorithm}] after "
              f"{result.attempts} attempts ({result.duration_s:.1f}s): "
              f"{result.plaintext}")
        return 0
    print(f"[-] Not found after {result.attempts} attempts "
          f"({result.duration_s:.1f}s)")
    return 1


def cmd_dirbust(args) -> int:
    extensions = tuple(args.ext.split(',')) if args.ext else ('',)
    buster = DirBuster(timeout=args.timeout)
    print(f"[*] Brute-forcing {args.url} (ext: {extensions or 'none'})...")
    try:
        findings = buster.bust_file(args.url, args.wordlist, extensions)
    except OSError as e:
        print(f"[!] Cannot read wordlist: {e}")
        return 2
    for f in findings:
        print(f"[+] {f.status}  {f.url}  ({f.size} bytes)")
    print(f"[*] {len(findings)} path(s) found")
    return 0 if findings else 1


def cmd_serve(args) -> int:
    print(f"[*] Serving {args.file} on {args.host}:{args.port} "
          f"(one-shot)...")
    sent = NetRelay.serve_file(args.file, args.host, args.port)
    print(f"[+] Sent {sent} bytes, listener closed")
    return 0


def cmd_fetch(args) -> int:
    print(f"[*] Fetching from {args.host}:{args.port} -> {args.output}")
    got = NetRelay.fetch_file(args.host, args.port, args.output)
    print(f"[+] Received {got} bytes -> {args.output}")
    return 0


def cmd_echo_listen(args) -> int:
    print(f"[*] Echo listener on {args.host}:{args.port} (one-shot)...")
    msg = NetRelay.echo_server(args.host, args.port)
    print(f"[+] Echoed: {msg!r}")
    return 0


def cmd_echo_send(args) -> int:
    reply = NetRelay.echo_client(args.host, args.port, args.message)
    print(f"[+] Reply: {reply!r}")
    return 0 if reply == args.message else 1


# ----------------------------------------------------------------------
# Blue team commands
# ----------------------------------------------------------------------

def cmd_fim_baseline(args) -> int:
    fim = FileIntegrityMonitor()
    snap = fim.baseline(args.root, args.output)
    print(f"[+] Baseline of {snap['root']}: {len(snap['files'])} files "
          f"-> {args.output}")
    return 0


def cmd_fim_check(args) -> int:
    fim = FileIntegrityMonitor()
    result = fim.check(args.root, args.baseline)
    for path in result.added:
        print(f"[!] ADDED:    {path}")
    for path in result.removed:
        print(f"[!] REMOVED:  {path}")
    for path in result.modified:
        print(f"[!] MODIFIED: {path}")
    changes = len(result.added) + len(result.removed) + len(result.modified)
    print(f"[*] {changes} change(s), {result.unchanged} file(s) unchanged")
    return 1 if changes else 0


def cmd_log_auth(args) -> int:
    report = LogAnalyzer().analyze_auth(args.path, args.threshold)
    print(f"[*] Failed logins: {report.total_failed}, "
          f"accepted: {report.total_accepted}")
    for ip, n in sorted(report.failed_by_ip.items(),
                        key=lambda kv: -kv[1])[:10]:
        marker = " <-- BRUTE FORCE" if ip in report.brute_force_ips else ""
        print(f"    {ip:<16} {n} failure(s){marker}")
    for user, ip in report.accepted_logins:
        print(f"[+] Accepted login: {user} from {ip}")
    return 1 if report.brute_force_ips else 0


def cmd_log_web(args) -> int:
    report = LogAnalyzer().analyze_access(args.path, args.threshold)
    print(f"[*] Requests: {report.total_requests}, "
          f"statuses: {report.status_histogram}")
    print("    Top IPs:")
    for ip, n in report.top_ips:
        print(f"    {ip:<16} {n}")
    if report.top_404_paths:
        print("    Top 404 paths:")
        for path, n in report.top_404_paths:
            print(f"    {path:<30} {n}")
    for ip in report.scanner_suspects:
        print(f"[!] Scanner suspect (many 404s): {ip}")
    return 1 if report.scanner_suspects else 0


def cmd_hunt(args) -> int:
    rules = []
    if args.hex:
        rules.append(ArtifactScanner.rule_from_hex('custom', args.hex))
    matches = ArtifactScanner(extra_rules=rules).scan(args.path)
    for m in matches:
        print(f"[!] {m.path}  ({m.size} bytes)\n      {m.rule}: "
              f"{m.description}")
    print(f"[*] {len(matches)} artifact(s) found")
    return 1 if matches else 0


def cmd_ports(args) -> int:
    snap = SystemSnapshot()
    listeners = snap.listening_sockets()
    if args.expect:
        expected = parse_ports(args.expect)
        unexpected = {l.port for l in snap.unexpected_listeners(expected)}
    else:
        unexpected = set()
    for l in listeners:
        marker = "  <-- UNEXPECTED" if l.port in unexpected else ""
        print(f"    {l.address:>39}:{l.port}{marker}")
    print(f"[*] {len(listeners)} listener(s), {len(unexpected)} unexpected")
    return 1 if unexpected else 0


def cmd_procs(args) -> int:
    procs = SystemSnapshot.processes()
    for pid, name in procs:
        print(f"    {pid:>7}  {name}")
    print(f"[*] {len(procs)} process(es)")
    return 0


# ----------------------------------------------------------------------
# Argument parsing
# ----------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='vesper_toolkit',
        description='Vesper ESP Red/Blue Lab Toolkit')
    sub = p.add_subparsers(dest='command', required=True)

    s = sub.add_parser('sweep', help='Host discovery sweep (red)')
    s.add_argument('network', help="CIDR, e.g. 192.168.56.0/24")
    s.add_argument('--timeout', type=float, default=0.5)
    s.add_argument('--probe-ports', type=int, nargs='+',
                   default=[22, 80, 443, 445, 3389])
    s.set_defaults(func=cmd_sweep)

    s = sub.add_parser('scan', help='Port scan + banner grab (red)')
    s.add_argument('host')
    s.add_argument('--ports', help="e.g. '22,80,8000-8100' "
                                   "(default: common services)")
    s.add_argument('--timeout', type=float, default=1.0)
    s.add_argument('--no-banners', action='store_true')
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser('crack', help='Dictionary-attack a hash (red)')
    s.add_argument('hash')
    s.add_argument('wordlist')
    s.add_argument('--algorithm',
                   choices=HashCracker.SUPPORTED, default=None)
    s.set_defaults(func=cmd_crack)

    s = sub.add_parser('dirbust', help='HTTP path brute-force (red)')
    s.add_argument('url')
    s.add_argument('wordlist')
    s.add_argument('--ext', help="Extensions, e.g. '.php,.txt'")
    s.add_argument('--timeout', type=float, default=5.0)
    s.set_defaults(func=cmd_dirbust)

    s = sub.add_parser('serve', help='One-shot file sender (red)')
    s.add_argument('file')
    s.add_argument('--host', default='0.0.0.0')
    s.add_argument('--port', type=int, required=True)
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser('fetch', help='One-shot file fetcher (red)')
    s.add_argument('host')
    s.add_argument('port', type=int)
    s.add_argument('output')
    s.set_defaults(func=cmd_fetch)

    s = sub.add_parser('echo-listen', help='One-shot echo listener (red)')
    s.add_argument('--host', default='0.0.0.0')
    s.add_argument('--port', type=int, required=True)
    s.set_defaults(func=cmd_echo_listen)

    s = sub.add_parser('echo-send', help='Echo connectivity check (red)')
    s.add_argument('host')
    s.add_argument('port', type=int)
    s.add_argument('message')
    s.set_defaults(func=cmd_echo_send)

    s = sub.add_parser('fim-baseline', help='File-integrity baseline (blue)')
    s.add_argument('root')
    s.add_argument('output', help='Baseline JSON output path')
    s.set_defaults(func=cmd_fim_baseline)

    s = sub.add_parser('fim-check', help='File-integrity check (blue)')
    s.add_argument('root')
    s.add_argument('baseline', help='Baseline JSON from fim-baseline')
    s.set_defaults(func=cmd_fim_check)

    s = sub.add_parser('log-auth', help='Analyze auth.log (blue)')
    s.add_argument('path')
    s.add_argument('--threshold', type=int, default=None,
                   help='Brute-force cutoff (default 5)')
    s.set_defaults(func=cmd_log_auth)

    s = sub.add_parser('log-web', help='Analyze web access log (blue)')
    s.add_argument('path')
    s.add_argument('--threshold', type=int, default=None,
                   help='Scanner-suspect 404 cutoff (default 10)')
    s.set_defaults(func=cmd_log_web)

    s = sub.add_parser('hunt', help='Hunt Vesper artifacts (blue)')
    s.add_argument('path', help='File or directory to scan')
    s.add_argument('--hex', help='Extra custom byte pattern (hex)')
    s.set_defaults(func=cmd_hunt)

    s = sub.add_parser('ports', help='Listening sockets inventory (blue)')
    s.add_argument('--expect', help="Expected ports, e.g. '22,80,443'")
    s.set_defaults(func=cmd_ports)

    s = sub.add_parser('procs', help='Process inventory (blue)')
    s.set_defaults(func=cmd_procs)

    return p


def main() -> int:
    args = build_parser().parse_args()
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n[!] Interrupted")
        return 130
    except ValueError as e:
        print(f"[!] {e}")
        return 2


if __name__ == '__main__':
    sys.exit(main())
