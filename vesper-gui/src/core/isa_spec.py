"""
Vesper ESP ISA Specification - Single Source of Truth

Mirrors vesper-esp/src/vm/modules/config/isa_config.asm exactly. Every
consumer of opcode information (GUI opcode browser, assembler, disassembler,
interpreter, documentation) reads from this module so the Python tooling can
never drift from the NASM VM. tests/test_isa_spec.py enforces the match by
parsing isa_config.asm and comparing every %define OP_* value.

The `implemented` flag reflects what the ASM VM actually executes today:
  - Core/Arithmetic (0x00-0x0C) and HALT (0xFF): jump-table handlers in
    op_mov.asm / op_arith.asm (fixed and verified December 2026)
  - Logic (0x0D-0x15), Control Flow (0x16-0x1A) and Stack (0x1B-0x1E):
    jump-table handlers in op_logic.asm / op_jump.asm / op_stack.asm
    (Phase B, December 2026)
  - I/O (0x1F-0x22) and System (0x23-0x25): jump-table handlers in
    op_io.asm / op_system.asm (Phase C, December 2026) - native virtual
    port map, 1KB loopback network buffer, and a V0-numbered syscall ABI
  - Evasion (0x80-0x8D): routed by the dispatcher's unknown-opcode path to
    vm_handle_evasion_opcode in evasion.asm; 0x83-0x86 have real handlers in
    op_evasion.asm (Phase D, December 2026) - rotating-XOR region
    encode/decode (the vm_gsocket_encrypt_data algorithm), PRNG-driven junk
    work, and a jittered busy-wait delay
  - Malware capability range (0x90-0xA5): jump-table handlers in
    op_malware.asm (sandboxed virtual persistence/services/registry,
    loopback socket table, in-memory VFS, virtual process table) and
    op_crypto.asm (real AES-256-CBC and toy-RSA modexp) - Phase E,
    December 2026. Every defined opcode now has a working handler.
  - Host-backed network range (0xA6-0xA9): SOCKET_BIND/LISTEN/ACCEPT/CLOSE
    in op_malware.asm bridged to real host sockets through
    vesper-esp/src/os/services/vm_host_net.asm (In-Memory Services phase,
    December 2026) - lets .vsp programs run genuine services (HTTP server,
    etc.) whose content lives only in VM memory. Sockets remain
    loopback-simulated until a program explicitly binds/accepts.
"""

from dataclasses import dataclass
from typing import Dict, Tuple


# Instruction operand encodings (byte layouts used by the real VM)
ENCODING_FORMATS = {
    "NONE":     "No operands",
    "R":        "[reg]",
    "IMM8":     "[imm8]",
    "R_IMM8":   "[reg] [imm8]",
    "R_IMM16":  "[reg] [imm16-le]",
    "R_R":      "[src_reg] [dst_reg]",
    "R_ADDR16": "[reg] [addr16-le]",
    "ADDR16":   "[addr16-le]",
}

# Registers and flags (mirror isa_config.asm)
NUM_VREGS = 8
REGISTERS = tuple(f"V{i}" for i in range(NUM_VREGS))
REG_PC, REG_SP, REG_FLAGS = 8, 9, 10

FLAG_ZERO = 0x01
FLAG_CARRY = 0x02
FLAG_OVERFLOW = 0x04
FLAG_SIGN = 0x08
FLAG_DEBUG = 0x10
FLAG_POLY_MODE = 0x20

# Memory layout (mirror vm_memory.asm - the layout the runtime enforces)
VM_MEMORY_SIZE = 65536
ROM_START, ROM_END = 0x0000, 0x0FFF
HEAP_START, HEAP_END = 0x1000, 0x7FFF
STACK_START, STACK_END = 0x8000, 0x83FF


@dataclass(frozen=True)
class InstructionSpec:
    """One entry of the Vesper ISA"""
    opcode: int
    mnemonic: str
    description: str
    encoding: str          # key into ENCODING_FORMATS
    category: str
    implemented: bool      # has a working handler in the ASM VM
    handler: str           # ASM handler symbol ("" when none)
    cycles: int = 1


def _op(opcode, mnemonic, description, encoding, category,
        implemented, handler, cycles):
    return InstructionSpec(opcode, mnemonic, description, encoding,
                           category, implemented, handler, cycles)

# Ordered by opcode value, mirroring isa_config.asm section by section.
INSTRUCTIONS: Tuple[InstructionSpec, ...] = (
    # --- Data movement (op_mov.asm) ---
    _op(0x00, "NOP",     "No operation (50% polymorphic morph chance)", "NONE",     "Core", True,  "opcode_nop", 1),
    _op(0x01, "MOV_IMM", "Move 16-bit immediate into register",         "R_IMM16",  "Core", True,  "opcode_mov_imm", 1),
    _op(0x02, "MOV_REG", "Move register to register (src, dst)",        "R_R",      "Core", True,  "opcode_mov_reg", 1),
    _op(0x03, "LOAD",    "Load 64-bit value from memory[addr16]",       "R_ADDR16", "Core", True,  "opcode_load", 2),
    _op(0x04, "STORE",   "Store 64-bit register to memory[addr16]",     "R_ADDR16", "Core", True,  "opcode_store", 2),

    # --- Arithmetic (op_arith.asm) ---
    _op(0x05, "ADD_IMM", "Add 8-bit immediate to register",              "R_IMM8", "Arithmetic", True, "opcode_add_imm", 2),
    _op(0x06, "ADD_REG", "Add register to register (dst += src)",        "R_R",    "Arithmetic", True, "opcode_add_reg", 2),
    _op(0x07, "SUB_IMM", "Subtract 8-bit immediate from register",       "R_IMM8", "Arithmetic", True, "opcode_sub_imm", 2),
    _op(0x08, "SUB_REG", "Subtract register from register (dst -= src)", "R_R",    "Arithmetic", True, "opcode_sub_reg", 2),
    _op(0x09, "MUL_IMM", "Multiply register by 8-bit immediate",         "R_IMM8", "Arithmetic", True, "opcode_mul_imm", 3),
    _op(0x0A, "MUL_REG", "Multiply register by register (dst *= src)",   "R_R",    "Arithmetic", True, "opcode_mul_reg", 3),
    _op(0x0B, "DIV_IMM", "Divide register by immediate (rem -> next reg)", "R_IMM8", "Arithmetic", True, "opcode_div_imm", 4),
    _op(0x0C, "DIV_REG", "Divide register by register (rem -> src+1)",   "R_R",    "Arithmetic", True, "opcode_div_reg", 4),

    # --- Logic (op_logic.asm) ---
    _op(0x0D, "AND_IMM", "Bitwise AND with immediate",  "R_IMM8", "Logic", True, "opcode_and_imm", 2),
    _op(0x0E, "AND_REG", "Bitwise AND register (dst &= src)", "R_R", "Logic", True, "opcode_and_reg", 2),
    _op(0x0F, "OR_IMM",  "Bitwise OR with immediate",   "R_IMM8", "Logic", True, "opcode_or_imm", 2),
    _op(0x10, "OR_REG",  "Bitwise OR register (dst |= src)",  "R_R", "Logic", True, "opcode_or_reg", 2),
    _op(0x11, "XOR_IMM", "Bitwise XOR with immediate",  "R_IMM8", "Logic", True, "opcode_xor_imm", 2),
    _op(0x12, "XOR_REG", "Bitwise XOR register (dst ^= src)", "R_R", "Logic", True, "opcode_xor_reg", 2),
    _op(0x13, "NOT",     "Bitwise NOT register",        "R",      "Logic", True, "opcode_not", 2),
    _op(0x14, "SHL",     "Shift register left by immediate (count masked to 0-63)",  "R_IMM8", "Logic", True, "opcode_shl", 2),
    _op(0x15, "SHR",     "Shift register right by immediate (count masked to 0-63)", "R_IMM8", "Logic", True, "opcode_shr", 2),

    # --- Control flow (op_jump.asm) ---
    _op(0x16, "JMP",  "Unconditional jump to addr16", "ADDR16", "Control Flow", True, "opcode_jmp", 3),
    _op(0x17, "JZ",   "Jump if zero flag set",        "ADDR16", "Control Flow", True, "opcode_jz", 3),
    _op(0x18, "JNZ",  "Jump if zero flag clear",      "ADDR16", "Control Flow", True, "opcode_jnz", 3),
    _op(0x19, "CALL", "Call subroutine at addr16 (pushes return address)", "ADDR16", "Control Flow", True, "opcode_call", 4),
    _op(0x1A, "RET",  "Return from subroutine (pops return address)",      "NONE",   "Control Flow", True, "opcode_ret", 4),

    # --- Stack (op_stack.asm; delegates to vm_push_stack/vm_pop_stack) ---
    _op(0x1B, "PUSH",     "Push register onto VM stack", "R",    "Stack", True, "opcode_push", 2),
    _op(0x1C, "POP",      "Pop VM stack into register",  "R",    "Stack", True, "opcode_pop", 2),
    _op(0x1D, "PUSH_ALL", "Push all registers (V0-V7)",  "NONE", "Stack", True, "opcode_push_all", 8),
    _op(0x1E, "POP_ALL",  "Pop all registers (reverse order)", "NONE", "Stack", True, "opcode_pop_all", 8),

    # --- I/O (op_io.asm; port # in register, data via next register) ---
    _op(0x1F, "READ_PORT",     "Read virtual I/O port (port # in reg) into register", "R", "I/O", True, "opcode_read_port", 4),
    _op(0x20, "WRITE_PORT",    "Write next register to virtual I/O port (port # in reg)", "R", "I/O", True, "opcode_write_port", 4),
    _op(0x21, "NETWORK_READ",  "Read up to reg bytes from loopback net buffer into memory[addr16]", "R_ADDR16", "I/O", True, "opcode_network_read", 25),
    _op(0x22, "NETWORK_WRITE", "Write reg bytes from memory[addr16] to loopback net buffer",        "R_ADDR16", "I/O", True, "opcode_network_write", 25),

    # --- System (op_system.asm) ---
    _op(0x23, "SYSCALL",    "VM system call (number in V0: print char/string, time, random)", "NONE", "System", True, "opcode_syscall", 3),
    _op(0x24, "GET_TIME",   "Read CPU timestamp counter into register (anti-debug)",          "R",    "System", True, "opcode_get_time", 8),
    _op(0x25, "GET_RANDOM", "Read PRNG value into register",                                  "R",    "System", True, "opcode_get_random", 6),

    # --- Evasion opcodes (routed to vm_handle_evasion_opcode in evasion.asm) ---
    _op(0x80, "POLY_NOP",  "NOP that can morph into other instructions", "NONE", "Evasion", True, "vm_handle_evasion_opcode", 2),
    _op(0x81, "POLY_JMP",  "Jump with dynamically calculated target",    "NONE", "Evasion", True, "vm_handle_evasion_opcode", 3),
    _op(0x82, "POLY_DATA", "Data interpretable multiple ways",           "NONE", "Evasion", True, "vm_handle_evasion_opcode", 2),
    _op(0x83, "ENCODE",    "Rotating-XOR encode region (reg=len, next reg=key, [addr16])", "R_ADDR16", "Evasion", True, "vm_handle_evasion_opcode", 10),
    _op(0x84, "DECODE",    "Rotating-XOR decode region (same transform as ENCODE)",        "R_ADDR16", "Evasion", True, "vm_handle_evasion_opcode", 10),
    _op(0x85, "JUNK",      "Burn 1-16 PRNG-chosen dummy iterations (no state change)",     "NONE", "Evasion", True, "vm_handle_evasion_opcode", 2),
    _op(0x86, "DELAY",     "Variable busy-wait: imm8*4096 + jitter iterations",            "IMM8", "Evasion", True, "vm_handle_evasion_opcode", 5),
    _op(0x87, "CHECK_DEBUG",   "Detect debugger, result in VM flags",  "NONE", "Evasion", True, "vm_handle_evasion_opcode", 12),
    _op(0x88, "CHECK_VM",      "Detect virtual machine, result in flags", "NONE", "Evasion", True, "vm_handle_evasion_opcode", 12),
    _op(0x89, "CHECK_SANDBOX", "Detect sandbox, result in flags",      "NONE", "Evasion", True, "vm_handle_evasion_opcode", 12),
    _op(0x8A, "CRASH_DEBUG",   "Halt if a debugger is detected",       "NONE", "Evasion", True, "vm_handle_evasion_opcode", 12),
    _op(0x8B, "HIDE_DATA",     "Steganographically hide data in memory", "NONE", "Evasion", True, "vm_handle_evasion_opcode", 15),
    _op(0x8C, "RETRIEVE",      "Retrieve previously hidden data",      "NONE", "Evasion", True, "vm_handle_evasion_opcode", 15),
    _op(0x8D, "ERASE_TRACE",   "Erase execution traces (anti-forensics)", "NONE", "Evasion", True, "vm_handle_evasion_opcode", 20),

    # --- Malware capability range (op_malware.asm / op_crypto.asm, Phase E) ---
    _op(0x90, "INSTALL_PERSIST", "Set virtual autorun bit N (V0: 0 new, 1 present, -1 invalid)", "IMM8", "Persistence", True, "opcode_install_persist", 30),
    _op(0x91, "CREATE_SERVICE",  "Register virtual service (Vx <- handle, -1 dup/full)", "R_ADDR16", "Persistence", True, "opcode_create_service", 30),
    _op(0x92, "MODIFY_REGISTRY", "Write virtual registry value, FNV-1a hashed key (Vx <- slot)", "R_ADDR16", "Persistence", True, "opcode_modify_registry", 30),
    _op(0x93, "SOCKET_CREATE",   "Allocate virtual socket (Vx <- handle, imm8 = protocol)", "R_IMM8", "Network", True, "opcode_socket_create", 20),
    _op(0x94, "SOCKET_CONNECT",  "Connect virtual socket to simulated host (Vx = handle)", "R_ADDR16", "Network", True, "opcode_socket_connect", 30),
    _op(0x95, "SOCKET_SEND",     "Queue bytes to socket (Vx = handle, V(x+1) = len)", "R_ADDR16", "Network", True, "opcode_socket_send", 25),
    _op(0x96, "SOCKET_RECV",     "Dequeue bytes from socket (Vx = handle, V(x+1) = max)", "R_ADDR16", "Network", True, "opcode_socket_recv", 25),
    _op(0x97, "FILE_CREATE",     "Create virtual file (Vx <- handle, -1 dup/full)", "R_ADDR16", "File System", True, "opcode_file_create", 20),
    _op(0x98, "FILE_READ",       "Read virtual file (Vx = handle, V(x+1) = max)",   "R_ADDR16", "File System", True, "opcode_file_read", 25),
    _op(0x99, "FILE_WRITE",      "Overwrite virtual file (Vx = handle, V(x+1) = len)", "R_ADDR16", "File System", True, "opcode_file_write", 25),
    _op(0x9A, "FILE_DELETE",     "Delete virtual file by name (Vx <- 0, -1 missing)", "R_ADDR16", "File System", True, "opcode_file_delete", 20),
    _op(0x9B, "FILE_ENUM",       "List virtual files newline-separated (Vx = max)", "R_ADDR16", "File System", True, "opcode_file_enum", 25),
    _op(0x9C, "PROC_CREATE",     "Spawn virtual process (Vx <- pid, -1 dup/full)",  "R_ADDR16", "Process", True, "opcode_proc_create", 25),
    _op(0x9D, "PROC_INJECT",     "Simulate injection (Vx = pid, V(x+1) = len)",     "R_ADDR16", "Process", True, "opcode_proc_inject", 30),
    _op(0x9E, "PROC_ENUM",       "Print virtual process table (Vx <- count)",       "R",        "Process", True, "opcode_proc_enum", 25),
    _op(0x9F, "PROC_KILL",       "Kill virtual process by pid (Vx <- 0, -1 missing)", "R",      "Process", True, "opcode_proc_kill", 20),
    _op(0xA0, "AES_INIT",        "Expand 32-byte AES-256 key (Vx = key addr16)",    "R",        "Crypto", True, "opcode_aes_init", 15),
    _op(0xA1, "AES_ENCRYPT",     "AES-256-CBC encrypt region in place, zero IV (Vx = len)", "R_ADDR16", "Crypto", True, "opcode_aes_encrypt", 30),
    _op(0xA2, "AES_DECRYPT",     "AES-256-CBC decrypt region in place, zero IV (Vx = len)", "R_ADDR16", "Crypto", True, "opcode_aes_decrypt", 30),
    _op(0xA3, "RSA_INIT",        "Load [n, e, d] qwords for toy RSA (Vx = key addr16)", "R",    "Crypto", True, "opcode_rsa_init", 15),
    _op(0xA4, "RSA_ENCRYPT",     "RSA block modexp m^e mod n in place (Vx = blocks)", "R_ADDR16", "Crypto", True, "opcode_rsa_encrypt", 40),
    _op(0xA5, "RSA_DECRYPT",     "RSA block modexp c^d mod n in place (Vx = blocks)", "R_ADDR16", "Crypto", True, "opcode_rsa_decrypt", 40),

    # --- Host-backed network services (op_malware.asm + os/services/vm_host_net.asm) ---
    _op(0xA6, "SOCKET_BIND",   "Bridge socket to a real host port (Vx = handle, imm16 = port)", "R_IMM16", "Network", True, "opcode_socket_bind", 30),
    _op(0xA7, "SOCKET_LISTEN", "Listen on host-bound socket, backlog 4 (Vx = handle)",         "R",       "Network", True, "opcode_socket_listen", 20),
    _op(0xA8, "SOCKET_ACCEPT", "Block until a client connects; Vx = listen handle -> client handle", "R", "Network", True, "opcode_socket_accept", 40),
    _op(0xA9, "SOCKET_CLOSE",  "Close socket (host fd if any) and free the slot (Vx = handle)", "R",      "Network", True, "opcode_socket_close", 15),

    # --- Terminator ---
    _op(0xFF, "HALT", "Halt VM execution (snapshots state, erases traces)", "NONE", "Core", True, "opcode_halt", 1),
)

# Lookup tables
OPCODES: Dict[int, InstructionSpec] = {i.opcode: i for i in INSTRUCTIONS}
MNEMONICS: Dict[str, InstructionSpec] = {i.mnemonic: i for i in INSTRUCTIONS}

# Category -> opcodes (derived, so it can never disagree with INSTRUCTIONS)
INSTRUCTION_CATEGORIES: Dict[str, list] = {}
for _i in INSTRUCTIONS:
    INSTRUCTION_CATEGORIES.setdefault(_i.category, []).append(_i.opcode)

# Opcodes the ASM VM executes today
IMPLEMENTED_OPCODES = frozenset(
    i.opcode for i in INSTRUCTIONS if i.implemented)


def get_instruction(opcode: int) -> InstructionSpec:
    """Spec for one opcode value (raises KeyError for undefined values)"""
    return OPCODES[opcode]


def is_defined(opcode: int) -> bool:
    """True if the opcode has an ISA definition (even unimplemented)"""
    return opcode in OPCODES


def is_implemented(opcode: int) -> bool:
    """True if the ASM VM can execute this opcode today"""
    return opcode in IMPLEMENTED_OPCODES
