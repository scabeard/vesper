# Vesper In-Memory Services

**Real network services whose code *and content* exist only inside the
Vesper VM's 64KB memory while they run.**

This section is the home for a new class of lab capability: programs that
go beyond the sandboxed simulations and run *genuine* services on the lab
network - served straight out of VM memory. Kill the VM and the service
leaves nothing behind: no files, no artifacts, just a closed port.

## What's here

| # | Program | What it does |
|---|---------|--------------|
| 01 | `01_in_memory_webserver.vsp` | A real HTTP server inside the VM. The HTML page lives in the program's `.data` section; browsing to the VM is answered directly from VM memory. |

## Quick start

```bash
cd services
./run_webserver.sh          # assemble + serve on 0.0.0.0:8080
./run_webserver.sh 9090     # same, on another port
```

Then browse to `http://<this-vm-ip>:8080/` from any lab machine (or
`http://127.0.0.1:8080/` locally). The operator console shows the VM banner
and prints one `.` per request served. Ctrl+C stops the server.

## How it works

Four opcodes (0xA6-0xA9) bridge the VM's virtual socket table to **real host
sockets** through `vesper-esp/src/os/services/vm_host_net.asm` (raw Linux
x86-64 syscalls):

| Opcode | Mnemonic | Encoding | Semantics |
|--------|----------|----------|-----------|
| 0xA6 | `socket_bind vx, port` | R_IMM16 | open real TCP socket, bind 0.0.0.0:port; `vx <- 0/-1` |
| 0xA7 | `socket_listen vx` | R | listen (backlog 4); socket state -> listening |
| 0xA8 | `socket_accept vx` | R | **blocks** until a client connects; `vx <- client handle` (new slot) |
| 0xA9 | `socket_close vx` | R | close host fd (if any), free the slot |

`socket_send` / `socket_recv` (0x95/0x96) are host-aware: a socket that was
bound or accepted moves bytes on the real host fd; every other socket keeps
the classic 256-byte loopback simulation, so all 17 `examples/` programs and
the whole test suite behave exactly as before. This is an **opt-in** bridge -
a program touches the real network only if it explicitly binds or accepts.

Supporting pieces:

```
vesper-esp/src/os/services/vm_host_net.asm   # the syscall bridge
vesper-esp/src/vm/modules/opcodes/op_malware.asm  # 0xA6-0xA9 + host-aware send/recv
services/run_webserver.sh                    # assemble + launch helper
vesper-gui/tests/test_hostnet.py             # end-to-end HTTP test
```

## Safety notes

- `socket_bind` listens on **all interfaces** (0.0.0.0) so other lab VMs can
  reach the service - run this on an isolated lab network.
- The bridge uses `MSG_NOSIGNAL`, so a browser that disconnects early cannot
  crash the VM with SIGPIPE.
- Everything still runs under the VM dispatcher: the service is a .vsp
  program executing on the custom ISA, not native code.

## Writing your own in-memory service

The pattern from `01_in_memory_webserver.vsp` generalizes:

```asm
    socket_create v6, 0         ; listener
    mov v5, v6
    socket_bind v5, PORT
    jnz fail
    mov v5, v6
    socket_listen v5
serve_loop:
    mov v5, v6
    socket_accept v5            ; blocks; v5 <- client handle
    ; ... socket_recv / socket_send on v5 (length/max in the next register)
    mov v2, v5
    socket_close v2
    jmp serve_loop
```

Mind the ABI: `socket_send`/`socket_recv` take the handle in `vx` and the
byte count in `v(x+1)`, and write the transferred count back into `vx` -
reload the handle between calls, exactly like the loopback examples do.

## Roadmap - other services to build here

- **02 - In-memory echo/chat server**: recv a line, send it back uppercased
  (exercises request parsing on the custom ISA)
- **03 - File-drop server**: HTTP POST receiver that stores uploads in the
  VM's sandboxed VFS (`file_create`/`file_write`) - a fully in-memory dead
  drop for the red/blue exercises
- **04 - DNS-style resolver**: tiny UDP-less name-to-answer service to pair
  with the toolkit's recon commands
- **05 - Redirector/pivot**: accept on one port, loopback-connect to a
  simulated C2, and splice the two - the stealth channel meeting the real one
