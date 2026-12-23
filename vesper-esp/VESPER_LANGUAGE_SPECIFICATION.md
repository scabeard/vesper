# Vesper Language Specification
## Custom Assembly Language for Virtual ESP Malware Lab

### Overview
Vesper is a custom assembly language designed specifically for the Virtual ESP VM. It combines the flexibility of Xtensa architecture with malware-focused instructions for advanced security research and analysis.

### Language Design Philosophy

#### 1. **Stealth-First Design**
- **Polymorphic Instructions**: Instructions that can change behavior dynamically
- **Anti-Analysis Features**: Built-in debugging and VM detection
- **Evasion-Centric**: Every instruction considers detection avoidance

#### 2. **Malware Research Focus**
- **Realistic Operations**: File, network, process manipulation
- **Encryption Support**: AES, RSA, custom algorithms
- **Persistence Mechanisms**: Registry, services, startup items

#### 3. **Educational Value**
- **Clear Syntax**: Easy to learn and understand
- **Comprehensive**: Covers all malware techniques
- **Practical**: Real-world applicable skills

### Instruction Categories

#### **Core Instructions (0x00-0x25)**
```assembly
; Basic Operations
NOP              ; No operation (0x00)
HALT             ; Stop execution (0xFF)

; Data Movement
MOV R1, #123     ; Move immediate to register (0x01)
MOV R1, R2       ; Move register to register (0x02)
LOAD R1, [0x1000] ; Load from memory (0x03)
STORE [0x1000], R1 ; Store to memory (0x04)

; Arithmetic
ADD R1, R2, #5   ; Add immediate (0x05)
ADD R1, R2, R3   ; Add registers (0x06)
SUB R1, R2, #3   ; Subtract immediate (0x07)
MUL R1, R2, #2   ; Multiply immediate (0x09)
DIV R1, R2, #4   ; Divide immediate (0x0B)

; Control Flow
JMP 0x2000       ; Unconditional jump (0x16)
JZ R1, 0x3000    ; Jump if zero (0x17)
JNZ R1, 0x3000   ; Jump if not zero (0x18)
CALL 0x4000      ; Call subroutine (0x19)
RET              ; Return from subroutine (0x1A)
```

#### **Evasion Instructions (0x80-0x8D)**
```assembly
; Polymorphic Operations
POLY_NOP         ; Polymorphic no-operation (0x80)
POLY_JMP 0x5000  ; Variable jump calculation (0x81)
POLY_DATA 0x1234 ; Multi-interpretation data (0x82)

; Obfuscation
ENCODE R1, R2    ; Encode with variable algorithm (0x83)
DECODE R1, R2    ; Decode data (0x84)
JUNK             ; Insert junk instructions (0x85)
DELAY #100       ; Variable delay (0x86)

; Anti-Debugging
CHECK_DEBUG      ; Detect debugging (0x87)
CHECK_VM         ; Detect virtual machine (0x88)
CHECK_SANDBOX    ; Detect sandbox (0x89)
CRASH_DEBUG      ; Crash if debugged (0x8A)

; Steganography
HIDE_DATA [addr] ; Hide data in memory (0x8B)
RETRIEVE [addr]  ; Retrieve hidden data (0x8C)
ERASE_TRACE      ; Erase execution traces (0x8D)
```

#### **Malware Instructions (0x90-0xA5)**
```assembly
; Persistence
INSTALL_PERSIST  ; Install persistence (0x90)
CREATE_SERVICE   ; Create system service (0x91)
MODIFY_REGISTRY  ; Modify registry (0x92)

; Network Operations
SOCKET_CREATE    ; Create socket (0x93)
SOCKET_CONNECT   ; Connect to C2 (0x94)
SOCKET_SEND      ; Send data to C2 (0x95)
SOCKET_RECV      ; Receive from C2 (0x96)

; Host-Backed Network (In-Memory Services)
SOCKET_BIND      ; Bind socket to a real host port (0xA6)
SOCKET_LISTEN    ; Listen on host-bound socket (0xA7)
SOCKET_ACCEPT    ; Accept a host connection, blocking (0xA8)
SOCKET_CLOSE     ; Close socket (host fd if any), free slot (0xA9)

; File System
FILE_CREATE      ; Create file (0x97)
FILE_READ        ; Read file (0x98)
FILE_WRITE       ; Write file (0x99)
FILE_DELETE      ; Delete file (0x9A)
FILE_ENUM        ; Enumerate files (0x9B)

; Process Manipulation
PROC_CREATE      ; Create process (0x9C)
PROC_INJECT      ; Inject into process (0x9D)
PROC_ENUM        ; Enumerate processes (0x9E)
PROC_KILL        ; Kill process (0x9F)

; Encryption
AES_INIT         ; Initialize AES (0xA0)
AES_ENCRYPT      ; AES encryption (0xA1)
AES_DECRYPT      ; AES decryption (0xA2)
RSA_INIT         ; Initialize RSA (0xA3)
RSA_ENCRYPT      ; RSA encryption (0xA4)
RSA_DECRYPT      ; RSA decryption (0xA5)
```

### Syntax Examples

#### **Basic Program Structure**
```assembly
; Vesper Program Header
PROGRAM malware_sample
VERSION 1.0
AUTHOR "Virtual ESP Lab"

; Data Section
SECTION .data
    c2_server:    db "192.168.1.100", 0
    port:         dw 4444
    payload:      db 0x90, 0x90, 0x90, 0x90

; Code Section
SECTION .text
    ENTRY main

main:
    ; Anti-analysis checks
    CHECK_VM
    JZ vm_detected, 0x100
    
    CHECK_DEBUG
    JZ debug_detected, 0x200
    
    ; Establish persistence
    MOV R1, #persistence_key
    MOV R2, #persistence_value
    INSTALL_PERSIST
    
    ; Network communication
    LOAD R1, [c2_server]
    LOAD R2, [port]
    SOCKET_CREATE
    SOCKET_CONNECT
    
    ; Main payload
    AES_INIT
    LOAD R1, [payload]
    AES_ENCRYPT
    
    ; Execute
    PROC_CREATE R1
    
    HALT

vm_detected:
    ; VM evasion routine
    JUNK
    DELAY #1000
    ERASE_TRACE
    HALT

debug_detected:
    ; Anti-debug routine
    CRASH_DEBUG
```

#### **Advanced Evasion Techniques**
```assembly
; Polymorphic Code Generation
polymorphic_routine:
    POLY_DATA encryption_key
    ENCODE R1, R2
    POLY_JMP decode_routine
    
    ; Insert variable junk
    JUNK
    JUNK
    JUNK
    
decode_routine:
    DECODE R1, R2
    RET

; Steganographic Data Hiding
steganography_demo:
    ; Hide data in unused memory regions
    HIDE_DATA sensitive_data
    HIDE_DATA encryption_keys
    
    ; Later retrieve
    RETRIEVE sensitive_data
    RETRIEVE encryption_keys
    
    RET

; Anti-Sandbox Timing
sandbox_evasion:
    GET_TIME R1
    ADD R1, R1, #5000  ; Wait 5 seconds
    CHECK_SANDBOX
    JNZ sandbox_detected, normal_execution
    
sandbox_detected:
    ; Sandbox detected - behave benignly
    FILE_CREATE "benign.log"
    STORE [logfile], "Normal operation"
    HALT
    
normal_execution:
    ; Normal malicious operation
    SOCKET_CONNECT c2_server
    FILE_ENUM "C:\Documents"
    PROC_INJECT target_process
    HALT
```

#### **Encryption and Decryption**
```assembly
; AES Encryption Example
aes_encryption:
    ; Initialize AES with key
    MOV R1, #aes_key_data
    MOV R2, #key_length
    AES_INIT
    
    ; Encrypt payload
    LOAD R3, [payload_address]
    LOAD R4, [payload_size]
    AES_ENCRYPT
    
    ; Execute encrypted payload
    PROC_CREATE R3
    RET

; RSA Public Key Encryption
rsa_encryption:
    ; Load public key
    MOV R1, #public_key_modulus
    MOV R2, #public_key_exponent
    RSA_INIT
    
    ; Encrypt sensitive data
    LOAD R3, [sensitive_data]
    LOAD R4, [data_size]
    RSA_ENCRYPT
    
    ; Send to C2
    SOCKET_SEND R3, R4
    RET

; Key Generation
generate_keys:
    ; Generate random AES key
    GET_RANDOM R1
    GET_RANDOM R2
    GET_RANDOM R3
    GET_RANDOM R4
    
    ; Store as encryption key
    STORE [aes_key], R1
    STORE [aes_key+4], R2
    STORE [aes_key+8], R3
    STORE [aes_key+12], R4
    
    RET
```

### Language Features

#### **1. Register System**
```assembly
; 8 General Purpose Registers (V0-V7)
V0, V1, V2, V3, V4, V5, V6, V7

; Special Registers
PC    ; Program Counter
SP    ; Stack Pointer
FLAGS ; Status Flags (Zero, Carry, Overflow, Sign, Debug, Poly)
```

#### **2. Addressing Modes**
```assembly
; Immediate
MOV V1, #123

; Register
MOV V1, V2

; Direct Memory
LOAD V1, [0x1000]

; Register Indirect
LOAD V1, [V2]

; Indexed
LOAD V1, [V2 + #4]

; Stack
PUSH V1
POP V2
```

#### **3. Data Types**
```assembly
; Bytes
db 0x41           ; Define byte
dw 0x1234         ; Define word (16-bit)
dd 0x12345678     ; Define double word (32-bit)

; Strings
msg: db "Hello World", 0

; Arrays
buffer: times 256 db 0
```

#### **4. Control Structures**
```assembly
; Conditional Branching
CMP V1, #0
JZ label_if_zero
JNZ label_if_not_zero

; Loops
MOV V1, #10
loop_start:
    DEC V1
    JNZ loop_start, loop_start

; Function Calls
CALL function_name
RET
```

### Advanced Language Constructs

#### **1. Macro System**
```assembly
; Define macros for common operations
%macro anti_debug 0
    CHECK_DEBUG
    JZ debug_routine, 0x100
    CHECK_VM
    JZ vm_routine, 0x200
%endmacro

; Usage
main:
    anti_debug
    ; Normal code here
    HALT
```

#### **2. Conditional Compilation**
```assembly
; Debug vs Release builds
%ifdef DEBUG
    DEBUG print_debug_info
%endif

%ifdef EVASION
    JUNK
    DELAY #100
%endif
```

#### **3. Include System**
```assembly
; Modular code organization
%include "evasion_routines.vsp"
%include "network_functions.vsp"
%include "encryption_lib.vsp"
```

### Naming Convention: "Vesper"

The language is named **Vesper** for several reasons:

1. **Stealth Association**: Vesper means "evening star" - appearing when things get dark
2. **Malware Theme**: Evokes mystery and隐蔽 (concealment)
3. **Professional Sound**: Sounds like a legitimate programming language
4. **Memorable**: Easy to remember and pronounce
5. **Unique**: Not commonly used in computing

### File Extensions
- `.vsp` - Vesper source files
- `.vobj` - Compiled Vesper objects
- `.vbin` - Vesper binary executables

### Compiler Integration
The Vesper compiler would:
1. Parse `.vsp` source files
2. Validate syntax and semantics
3. Generate opcode sequences
4. Handle macro expansion
5. Produce `.vbin` executables for the VM

This language provides a complete, professional framework for malware research while maintaining educational value and practical applicability.

---

## Implemented Assembler Dialect (December 2026)

The working assembler (`vesper-gui/src/core/assembler.py`, used by the GUI
Builder tab and available as a CLI) implements a strict subset of the syntax
above, restricted to what the VM's opcode handlers actually encode. Where
this section and the examples above disagree, **this section is authoritative**.

### Registers
`V0`-`V7` (canonical). `R0`-`R7` are accepted as aliases. Case-insensitive.

### Statements
```assembly
; comment
section .text            ; informational (.data also accepted)
org 0x1000               ; base address for labels (before any code/data)
name equ 0x42            ; numeric constant
label:                   ; code/data label (forward references allowed)
msg db "Hi", 0           ; byte data: strings, numbers, N dup(x)  (colon optional)
port dw 4444             ; 16-bit word, little-endian (labels/equ allowed)
```

### Instructions and encodings
Mnemonics are the base names from the ISA; the assembler picks the IMM/REG
variant from the operand types. `#` before an immediate is optional.

| Assembly                | Bytes              | Encoding  |
|-------------------------|--------------------|-----------|
| `mov v0, 66`            | `01 00 42 00`      | R_IMM16   |
| `mov v0, v1`            | `02 01 00`         | R_R `[op][src][dst]` |
| `add/sub/mul/div v0, 8` | `05 00 08` …       | R_IMM8    |
| `add/... v0, v1`        | `06 01 00` …       | R_R       |
| `load v0, [0x2000]`     | `03 00 00 20`      | R_ADDR16  |
| `store [0x2000], v0`    | `04 00 00 20`      | R_ADDR16 (either order) |
| `jmp/jz/jnz/call label` | `16 .. ..`         | ADDR16    |
| `not/push/pop v0`       | `13 00` …          | R         |
| `delay 100`             | `86 64`            | IMM8      |
| `nop` … `halt`          | `00` … `FF`        | NONE      |

Since Phase B (December 2026) the VM executes the full Core, Arithmetic,
Logic, Control Flow and Stack ranges (0x00-0x1E): the handlers live in
`op_logic.asm`, `op_jump.asm` and `op_stack.asm` and are wired into the
dispatcher jump table. Semantics of the Phase B handlers:

- **Logic** (`and`/`or`/`xor`/`not`, `shl`/`shr`): the result is written
  back to the (destination) register. `FLAG_ZERO` tracks the result;
  `FLAG_CARRY` receives the last bit shifted out for `shl`/`shr` and is
  cleared by the other logic ops; `FLAG_OVERFLOW` is cleared. Shift counts
  are masked to 0-63 by the hardware.
- **Control flow**: `jmp` sets the PC to an absolute 16-bit address;
  `jz`/`jnz` test `FLAG_ZERO` as left by the last arithmetic/logic
  instruction. `call` pushes the return address onto the VM stack
  (0x8000-0x83FF, grows downward) and jumps; `ret` pops it back into the
  PC. A `ret` on an empty stack pops 0.
- **Stack**: `push`/`pop` move one register to/from the VM stack;
  `push_all`/`pop_all` save and restore V0-V7 (popped in reverse order).
  `pop` also updates `FLAG_ZERO`. Overflow/underflow trigger the VM's
  evasion path.

Phase C (December 2026) added the I/O and System ranges (0x1F-0x25), so
every opcode from 0x00 to 0x25 now executes. Semantics:

- **Ports** (`read_port`/`write_port`): the register holds the port
  number. `read_port v0` replaces V0 with the value read;
  `write_port v0` writes V1 (the *next* register) to the port - V7 has
  no successor, so `write_port v7` is ignored. Port map:

  | Port | Name | Direction | Value |
  |------|------|-----------|-------|
  | 0 | `CONSOLE_OUT` | write | low byte of data -> host stdout |
  | 1 | `TIMER` | read | 64-bit CPU timestamp (`rdtsc`) |
  | 2 | `RANDOM` | read | next PRNG value |
  | 3 | `MEM_FREE` | read | free virtual memory bytes |
  | 4 | `CYCLES` | read | executed cycle count |
  | 5 | `LAST_OPCODE` | read | last executed opcode byte |

  Reads from unconnected ports return 0; writes to them are ignored.
- **Network** (`network_read`/`network_write`): a 1KB loopback ring
  buffer (a virtual NIC in loopback mode). `network_write v0, [addr]`
  appends V0 bytes from `memory[addr]` to the ring;
  `network_read v0, [addr]` takes up to V0 bytes from the ring into
  `memory[addr]`. Both clamp to the space/data available and to the end
  of the 64KB address space, and write the actual byte count back to the
  register (updating `FLAG_ZERO`).
- **System** (`get_time`/`get_random`/`syscall`): `get_time` stores the
  64-bit CPU timestamp counter in the register; `get_random` stores the
  next PRNG value. `syscall` uses a V0-numbered ABI (arguments in
  V1/V2, result in V0, `FLAG_ZERO` tracks the result):

  | V0 | Call | Arguments | Result in V0 |
  |----|------|-----------|--------------|
  | 1 | print char | V1 = character (low byte) | bytes written |
  | 2 | print string | V1 = addr16, V2 = length | bytes written (-1 if addr out of range) |
  | 3 | get time | - | 64-bit timestamp |
  | 4 | get random | - | PRNG value |
  | other | - | - | -1 |

Phase D (December 2026) gave the obfuscation opcodes 0x83-0x86 real
handlers (`op_evasion.asm`). Unlike the table-dispatched ranges, these are
reached through the dispatcher's unknown-opcode path and
`vm_handle_evasion_opcode` - the evasion range deliberately lives on a
separate code path, and evasion-path instructions do not increment the
cycle counter. Semantics:

- **`encode`/`decode`** (R_ADDR16): `encode v0, [addr]` applies an
  in-place rotating-XOR to a memory region - the same algorithm as
  `vm_gsocket_encrypt_data` and the Crypter tab's "Rotating XOR":
  `byte[i] ^= key32 low byte`, then `key32 = ROR(key32, 1)`. V0 holds the
  region length and the 32-bit key is the low half of V1 (the *next*
  register, like `write_port`/`div`); `encode v7` is ignored because V7
  has no successor. The length is clamped to the end of the 64KB address
  space, the actual byte count is written back to the length register,
  and `FLAG_ZERO` tracks the count. `decode` is the identical transform:
  the key schedule restarts from the same initial key, so encoding twice
  restores the original bytes.
- **`junk`**: draws a PRNG value and burns 1-16 dummy ALU iterations on a
  scratch host register. No VM registers, memory or flags change - the
  only observable effect is timing noise.
- **`delay N`** (IMM8): busy-waits `N * 4096` plus 0-4095 PRNG jitter
  iterations, so the same instruction never takes exactly the same time
  twice. Worst case is ~1M iterations (a few milliseconds). No
  architectural state change.

Phase E (December 2026) implemented the full malware-capability range
0x90-0xA5 (`op_malware.asm` + `op_crypto.asm`), wired into the dispatcher
jump table like the core ranges. Every capability is a **sandboxed
simulation**: all state lives in the module's own tables, and the only
host side effect is console output (`proc_enum`'s ps-style table). Results
are written back to the operand register and `FLAG_ZERO` tracks them;
errors return -1. Handlers that report a byte/block count consume the
register - reload the handle before the next call (see `socket_send` +
`socket_recv` in the table below).

- **Persistence** (virtual): `install_persist N` sets bit N of an 8-bit
  autorun mask (V0: 0 = new, 1 = already present, -1 = N > 7).
  `create_service vx, [name]` registers a service name (Vx <- handle,
  -1 duplicate/full). `modify_registry vx, [key]` hashes the key path
  (FNV-1a) into a 16-slot table (Vx = value, Vx <- slot, insert or
  update, -1 full).
- **Network** (loopback): `socket_create vx, proto` (Vx <- handle 0-3),
  `socket_connect vx, [host]` (host string validated, always connects -
  this is a lab), `socket_send vx, [addr]` / `socket_recv vx, [addr]`
  move bytes through the socket's 256-byte queue (Vx = handle,
  V(x+1) = length/max, Vx <- bytes moved).
- **Network** (host-backed, 0xA6-0xA9 - in-memory services):
  `socket_bind vx, port` bridges the socket to a real host port
  (Vx <- 0/-1), `socket_listen vx` (backlog 4), `socket_accept vx`
  (blocks; Vx <- client handle in a fresh slot), `socket_close vx`
  (closes the host fd, frees the slot). Host-backed sockets bypass the
  loopback queue: `socket_send` / `socket_recv` move bytes on the real
  host fd. Bridge: src/os/services/vm_host_net.asm; see /services.
- **File system** (in-memory VFS, 8 files x 256 bytes):
  `file_create vx, [name]`, `file_read` / `file_write` (Vx = handle,
  V(x+1) = max/len, Vx <- bytes), `file_delete vx, [name]`,
  `file_enum vx, [dest]` (newline-separated names, Vx = max).
- **Process** (virtual table, 8 slots): `proc_create vx, [name]`
  (Vx <- pid), `proc_inject vx, [payload]` (Vx = pid, V(x+1) = length;
  only the target's injected byte count grows), `proc_enum vx` (prints
  the table to the console, Vx <- count), `proc_kill vx` (Vx = pid).
- **Crypto** (real algorithms): `aes_init vx` expands the 32-byte
  AES-256 key at Vx into the module context; `aes_encrypt` /
  `aes_decrypt vx, [addr]` crypt Vx bytes in place, CBC with a zero IV,
  rounded down to a 16-byte multiple - byte-identical to a reference
  AES-256-CBC implementation (FIPS-197 verified). `rsa_init vx` loads
  three qwords [n, e, d] from Vx; `rsa_encrypt` / `rsa_decrypt
  vx, [addr]` replace each 8-byte block m (< n) with m^e mod n (or
  m^d mod n) via real square-and-multiply modexp with 128-bit
  intermediates - teaching-sized RSA with exact math.

Every opcode defined in the ISA now has a working handler, so the
assembler's "no handler in the VM yet" warning is obsolete for all
defined mnemonics (the drift tests in `tests/test_isa_spec.py` enforce
the match between `isa_spec.py`, `isa_config.asm` and the jump table).

### Output formats
- **Raw bytecode** - the bare instruction stream.
- **VSP container** (`.vspbin`) - 16-byte header (`"VESP"` magic, version
  dword = 1, size qword) + bytecode. Loadable by the real runtime, which
  maps the program at `0x1000` (`PROGRAM_LOAD_ADDR`); assemble with
  `--origin 0x1000` (the default) so absolute label addresses resolve.

### CLI
```bash
python3 vesper-gui/src/core/assembler.py program.vsp -o program.vspbin --listing
vesper-esp/build/vesper-esp-modular program.vspbin   # run on the real VM
```

Not yet implemented: macros (`%macro`), `%include`, conditional
compilation, register-indirect/indexed addressing, `CMP`/`DEC` (these have
no opcodes in `isa_config.asm`).
