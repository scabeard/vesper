# Vesper ESP Red/Blue Lab Toolkit

Standard pentesting and blue-team tools for the lab exercise. **Pure
Python 3 standard library** — no pip, no root, no PyQt. Copy
`vesper_toolkit.py` + `src/core/` onto any lab machine and run.

```bash
python3 vesper_toolkit.py <command> --help
```

The GUI's **Red/Blue Toolkit** tab wraps every command below and shows
the exact CLI invocation so it can be copied to a lab machine.

---

## 🔴 Red Team

| Command | What it does | Example |
|---|---|---|
| `sweep` | Host discovery via TCP-connect probes (no root, works when ICMP is filtered) | `python3 vesper_toolkit.py sweep 192.168.56.0/24` |
| `scan` | Threaded port scan + service ID + banner grab | `python3 vesper_toolkit.py scan 192.168.56.101 --ports 1-1024` |
| `crack` | Dictionary attack on md5/sha1/sha256/sha512/ntlm, auto-identifies hash type | `python3 vesper_toolkit.py crack 5f4dcc... wordlist.txt` |
| `dirbust` | HTTP directory/file brute-force (2xx/3xx/401/403 surfaced, 404s suppressed) | `python3 vesper_toolkit.py dirbust http://target/ words.txt --ext .php,.txt` |
| `serve` / `fetch` | Netcat-style one-shot file transfer (fetch retries until the listener is up) | `serve loot.tar --port 4444` / `fetch 10.0.0.1 4444 loot.tar` |
| `echo-listen` / `echo-send` | Connectivity/firewall-rule check | `echo-listen --port 4444` / `echo-send 10.0.0.1 4444 test` |

## 🔵 Blue Team

| Command | What it does | Example |
|---|---|---|
| `fim-baseline` / `fim-check` | SHA-256 file-integrity monitor: reports ADDED / REMOVED / MODIFIED | `fim-baseline /etc base.json` → later → `fim-check /etc base.json` |
| `log-auth` | auth.log analysis: failed logins by IP/user, accepted logins, brute-force flagging (>5 fails) | `python3 vesper_toolkit.py log-auth /var/log/auth.log` |
| `log-web` | access.log analysis: status histogram, top IPs, 404-flood scanner detection | `python3 vesper_toolkit.py log-web /var/log/apache2/access.log` |
| `hunt` | **Artifact hunter**: recursively finds files produced by the red side's own tooling — `VSPBIND1` binder trailers, `VSPOLY` crypter headers, plus custom hex patterns | `python3 vesper_toolkit.py hunt /home --hex deadbeef` |
| `ports` | Listening-socket inventory via /proc; flags ports outside an expected set | `python3 vesper_toolkit.py ports --expect 22,80,443` |
| `procs` | Process inventory via /proc | `python3 vesper_toolkit.py procs` |

**Exit codes:** the two sides use different conventions on purpose. **Red
tools** (`scan`, `crack`, `dirbust`, `echo-send`) return `0` when the attack
*succeeded* (open port found, hash cracked, path discovered), `1` when it
did not. **Blue tools** (`fim-check`, `log-auth`, `log-web`, `hunt`,
`ports`) return `0` = clean/nothing found, `1` = finding(s) (tampering,
brute-forcers, artifacts, unexpected listeners). `2` = usage error on both
sides. Designed for scripting and scoring.

---

## Suggested Exercise Flow

1. **Baseline (blue):** on the lab target, `fim-baseline /etc base.json`,
   `ports --expect 22,80`, note running `procs`.
2. **Recon (red):** `sweep` the lab subnet, `scan` the target,
   `dirbust` any web server found.
3. **Access simulation (red):** plant files with the Crypter/Binder
   (GUI), transfer them with `serve`/`fetch`, `crack` a captured hash.
4. **Detection (blue):** `hunt /home` finds the planted artifacts,
   `fim-check` shows the tampering, `log-auth` flags the brute force,
   `ports` exposes the red listener from step 3.
5. **Debrief:** every red action has a corresponding blue signal —
   walk through which controls caught what.

## Tests

```bash
cd vesper-gui
python3 -m unittest discover -s tests -v   # 35 tests, all offline/local
```
