# Vesper ESP Malware Lab

**An educational virtualization-based evasion research platform** — a complete
virtual machine with a custom instruction set, its own micro operating system,
VM-native networking, a builder/crypter/binder GUI, and a red/blue lab toolkit.

> ⚠️ **Educational use only.** Vesper ESP is a security-research and teaching
> project. It demonstrates malware *concepts* — virtualization-based
> obfuscation, packing, crypters — inside a self-contained virtual machine
> whose instruction set cannot execute host code. Run it (and especially the
> red/blue toolkit) only against systems and networks you own or have
> explicit permission to test. See [License & responsible use](#license--responsible-use).

## What it is

Signature-based antivirus detects malware by recognizing its instructions.
Vesper ESP makes those instructions unrecognizable: the payload never runs as
x86 at all — it runs inside a custom virtual machine with its own ISA, its own
OS kernel, and its own network stack, so every layer a scanner understands is
replaced by something it has never seen before.

The repository contains four pieces that together form a complete red/blue
lab exercise:

1. **`vesper-esp/`** — the VM runtime (NASM, x86-64): a custom 8-bit opcode
   ISA (79 opcodes, 8 encoding formats), 64KB memory, 8 general-purpose
   registers + PC/SP, a modular OS kernel (processes, interrupts, syscalls,
   scheduler), VM-native g-socket networking, and VM-internal tools (network
   scanner, credential dumper, memory analysis).
2. **`vesper-gui/`** — a PyQt6 GUI with five tabs — **Builder, Crypter,
   Binder, Red/Blue Toolkit, Live Demo** — plus a standalone assembler for
   the `.vsp` language and a 126-test suite.
3. **`examples/`** — an 18-program graded curriculum (plus templates) that
   goes from instruction encodings to a full kill-chain capstone, each
   program runnable on the real VM.
4. **`services/`** — in-memory services: an HTTP server whose page exists
   only inside the VM's 64KB memory (host-backed socket opcodes 0xA6–0xA9).

## Red/Blue lab toolkit

`vesper-gui/vesper_toolkit.py` is a pure-standard-library Python CLI —
nothing to install — designed to be copied onto any bare lab machine. The
GUI's **Red/Blue Toolkit** tab wraps every command and shows the exact CLI
invocation so it can be copied across.

- 🔴 **Red**: host-discovery sweep, threaded port scanner with banner
  grabbing, dictionary hash cracker (md5/sha1/sha256/sha512/ntlm), HTTP
  directory brute-forcer, netcat-style file relay, echo connectivity check.
- 🔵 **Blue**: SHA-256 file-integrity monitor, auth/web log analyzers,
  listening-port and process inventory — and an **artifact hunter** that
  detects files produced by this repository's own Crypter and Binder
  (`VSPOLY` headers, `VSPBIND1` trailers).

That last tool closes the lab loop: red builds a payload with the GUI, blue
hunts it on disk. See **vesper-gui/TOOLKIT.md** for the exercise cheat-sheet.

## Requirements

- **VM runtime build**: `nasm`, `gcc`, `make`, `ld` (binutils)
- **GUI** (Python 3): `PyQt6 >= 6.4`, `pygments >= 2.10`,
  `cryptography >= 3.4` — install with
  `pip3 install -r vesper-gui/requirements.txt`
  (or via apt: `python3-pyqt6 python3-pygments python3-cryptography`)
- **Tests**: `pytest` for the GUI suite (plain `python3 -m unittest` also
  works); the VM test programs are NASM-only (`make tests`)
- **Red/Blue toolkit**: pure Python stdlib — nothing to install

Debian/Ubuntu one-liner:

```bash
sudo apt install nasm gcc make binutils python3-pyqt6 python3-pygments python3-cryptography python3-pytest
```

## Quick start

```bash
./run_vesper.sh                               # build the VM and launch the GUI

# or manually:
cd vesper-esp && make                         # build the VM runtime
cd vesper-gui && python3 -m pytest tests/ -q  # 126 unit tests
cd examples && ./run_all.sh                   # assemble & run the curriculum on the VM
cd services && ./run_webserver.sh             # serve a website from INSIDE the VM's memory
```

Assemble and run your own `.vsp` program:

```bash
python3 vesper-gui/src/core/assembler.py prog.vsp -o prog.vspbin --listing
vesper-esp/build/vesper-esp-modular prog.vspbin
```

Red/blue lab exercises (works on any machine with just Python 3):

```bash
cd vesper-gui
python3 vesper_toolkit.py scan <target> --ports 1-1024   # red: recon
python3 vesper_toolkit.py hunt /home                     # blue: find red's artifacts
```

## Verification

```bash
cd vesper-esp && make test                       # VM self-test: V0=74, V1=42, exit 0
cd vesper-gui && python3 -m pytest tests/ -q     # 126/126 unit tests pass
```

## Repository layout

```
examples/        18-program .vsp curriculum + templates + run_all.sh + README
services/        in-memory HTTP server demo + launcher + README
vesper-esp/      NASM VM runtime (53 assembly modules), Makefile, language spec
vesper-gui/      PyQt6 GUI, assembler, red/blue toolkit CLI, tests, TOOLKIT.md
run_vesper.sh    one-command launcher (build VM + start GUI)
```

## Documentation

- `vesper-esp/VESPER_LANGUAGE_SPECIFICATION.md` — the `.vsp` language & ISA spec
- `vesper-gui/TOOLKIT.md` — red/blue lab exercise cheat-sheet
- `examples/README.md` — curriculum index (opcodes, encodings, expected output)
- `services/README.md` — in-memory services guide

## License & responsible use

Released under the **MIT License** — see [LICENSE](LICENSE).

This project is published for education and authorized security research.
The VM, its "malware" opcodes, and the crypter/binder are research artifacts
that execute only inside the Vesper virtual machine. The red/blue toolkit
contains standard pentesting and defensive utilities — use them only in a
lab or on infrastructure you are authorized to assess.
