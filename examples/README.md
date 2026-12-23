# Vesper ESP Example Programs

A graded curriculum of `.vsp` programs that show how the Vesper opcodes are
built and used. Every program is written in the **implemented assembler
dialect** (the authoritative section of
`vesper-esp/VESPER_LANGUAGE_SPECIFICATION.md`), assembles with the real
assembler, and runs on the real NASM VM.

## Build & run

```bash
./run_all.sh                 # assemble + run everything
./run_all.sh --listing       # also show byte-level listings

# or one at a time:
python3 ../vesper-gui/src/core/assembler.py 01_encoding_showcase.vsp \
    -o build/01.vspbin --listing
../vesper-esp/build/vesper-esp-modular build/01.vspbin
```

The Python test suite also guards these examples against ISA drift:
`cd ../vesper-gui && python3 -m pytest tests/test_examples.py -q`
(assembles every example, and runs them on the VM when the runtime binary
is available, checking each program's expected output).

## Templates

| File | Purpose |
|------|---------|
| `template_minimal.vsp` | Smallest valid program skeleton — copy and fill in |
| `template_annotated.vsp` | Boilerplate with the standard patterns: data definitions, print syscalls, subroutines with register preservation, compare-and-branch without CMP |

## Curriculum

| # | File | Opcodes covered | Encodings | Expected output |
|---|------|-----------------|-----------|-----------------|
| 01 | `01_encoding_showcase.vsp` | NOP, MOV_IMM, MOV_REG, ADD_IMM, STORE, LOAD, NOT, DELAY, JMP, HALT | **all 8 formats** | `V0 = 74, V2 = 74` |
| 02 | `02_data_movement.vsp` | MOV, LOAD, STORE, AND, SUB, JZ, SYSCALL | R_IMM16, R_ADDR16, R_IMM8, R_R | `Y` (round-trip + little-endian checks) |
| 03 | `03_countdown_loop.vsp` | MOV, ADD_IMM, SUB_IMM, JNZ | R_IMM16, R_IMM8, ADDR16 | `V0 = 0, V1 = 35` |
| 04 | `04_logic_flags.vsp` | AND/OR/XOR (imm+reg), NOT, SHL, SHR | R_IMM8, R_R, R | `OK` |
| 05 | `05_subroutines_stack.vsp` | CALL, RET, PUSH, POP, PUSH_ALL, POP_ALL | ADDR16, NONE, R | `OK` (nested calls, register preservation) |
| 06 | `06_hello_vm.vsp` | SYSCALL, WRITE_PORT | R_IMM16, R, NONE | `Hello, VM!` + `!` (console two ways) |
| 07 | `07_virtual_ports.vsp` | READ_PORT | R | `OK` (all 5 sensor ports verified) |
| 08 | `08_loopback_nic.vsp` | NETWORK_WRITE, NETWORK_READ | R_ADDR16 | `PING` (1KB loopback ring round-trip) |
| 09 | `09_self_decoding.vsp` | DECODE, ENCODE | R_ADDR16 | `Hello, VM!` (ciphertext at rest, plaintext only in flight) |
| 10 | `10_timing_noise.vsp` | JUNK, DELAY, GET_TIME | NONE, IMM8, R | `OK` (evasion ops change no architectural state) |
| 11 | `11_vfs_demo.vsp` | FILE_CREATE/WRITE/READ/ENUM/DELETE | R_ADDR16 | `HELLO`, `note.txt`, `OK` (sandboxed VFS) |
| 12 | `12_loopback_c2.vsp` | SOCKET_CREATE/CONNECT/SEND/RECV | R_IMM8, R_ADDR16 | `PING` (simulated C2 beacon loopback) |
| 13 | `13_persistence.vsp` | INSTALL_PERSIST, CREATE_SERVICE, MODIFY_REGISTRY | IMM8, R_ADDR16 | `OK` (virtual autorun/service/registry) |
| 14 | `14_process_table.vsp` | PROC_CREATE/INJECT/ENUM/KILL | R_ADDR16, R | ps-style table print, then `OK` |
| 15 | `15_aes_roundtrip.vsp` | AES_INIT, AES_ENCRYPT, AES_DECRYPT | R, R_ADDR16 | recovered plaintext (real AES-256-CBC) |
| 16 | `16_rsa_math.vsp` | RSA_INIT, RSA_ENCRYPT, RSA_DECRYPT | R, R_ADDR16 | `Y` (toy RSA: n=3233, e=17, d=2753) |
| 17 | `17_killchain_capstone.vsp` | persistence → VFS → ENCODE → socket exfil → DECODE → ERASE_TRACE | mixed | `BANK42$$` + `EXFIL COMPLETE` |
| 18 | `18_payload_secret.vsp` + `pack_selfdecrypt.py` | self-decrypting binary: DECODE stub + encrypted payload | R_IMM16, R_IMM8, R_R, R_ADDR16, ADDR16 | banner printed only after in-memory decrypt |

## Self-decrypting binaries (`pack_selfdecrypt.py`)

Example 18 is the payload half of a host↔VM exercise that closes the loop
between the Crypter tab and the VM. The packing logic lives in
`vesper-gui/src/core/packer.py` and is exposed three ways: this CLI, the
**GUI Builder tab** (output format *"Self-Decrypting VSP (VM-loadable)"*
with an optional Pack Key field), and the `core.packer` Python API. The
packer:

1. assembles the payload at the exact address where it will sit in memory
   (right after the stub),
2. encrypts the bytecode with the crypter's **VM-native rotating XOR** —
   byte-identical to the VM's `DECODE` opcode (0x84), so the host packs
   what only the VM can unpack,
3. emits a 25-byte cleartext stub that rebuilds the 32-bit key in V1
   (two 16-bit halves + `SHL`/`OR` — immediates are only 16 bits wide),
   runs `decode v0, [payload]` in place, and `jmp`s into the plaintext.

```bash
python3 pack_selfdecrypt.py 18_payload_secret.vsp -o build/18_packed.vspbin \
    --listing                       # see the stub + ciphertext bytes
strings build/18_packed.vspbin | grep -i launch    # -> nothing: static evasion
../vesper-esp/build/vesper-esp-modular build/18_packed.vspbin
```

Teaching points: the packed file contains no readable payload (try
`strings` / the blue team's `hunt --hex`), the plaintext exists only in VM
memory at runtime, and the whole mechanism is 7 instructions of the
standard dialect. Payload rules: no `org` directive (the packer picks the
address) and clean assembly. `--key` accepts any nonzero 32-bit value
(≤16-bit keys shrink the stub to 15 bytes).

## Idioms worth teaching (used throughout)

- **No CMP**: `sub`/`xor` set `FLAG_ZERO`; `jz`/`jnz` test it. Loop = `sub vX, 1` + `jnz`.
- **Testing for −1**: `not vX` yields 0 exactly when VX was all-ones, so
  `not` + `jz` is the check (`add vX, 1` takes the CPU carry path instead).
- **Consumed registers**: the malware-capability opcodes write byte/block
  counts back into the handle/length register — save handles and reload
  before every call (see 11, 12, 17).
- **Next-register operands**: `write_port v0` writes V1; `encode v6` takes
  its key in V7; `file_write v0` takes its length in V1.
- **qwords from dw**: there is no `dq` — 4 little-endian `dw` make one
  64-bit value (see 16's RSA key).
- **Evasion path**: ENCODE/DECODE/JUNK/DELAY run on the VM's evasion path
  and don't increment the cycle counter (compare port 4 in 07 vs 10).

## Note on `vesper-esp/src/vm/tests/memory_stress_test.vsp`

That file is written in the *aspirational* dialect from the first half of
the language spec (`CMP`, `DEC`, register-indirect addressing, `vm_*`
runtime calls) and does **not** assemble with the real assembler. The
examples here are the runnable reference for the implemented dialect.
