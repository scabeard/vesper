"""
Unit tests for the Vesper ESP assembler (core/assembler.py) and its
integration into the VM builder (core/vm_builder.py).

The golden vectors are tied to the VM's actual opcode handlers and to the
embedded demo program in vesper-esp/src/vm/modules/dispatcher_main.asm -
if the NASM ISA ever changes, these tests must change with it.

Run with: python3 -m unittest discover -s tests -v
"""

import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core.assembler import (
    assemble, build_vsp_container, listing_text,
    LOADER_ORIGIN, VSP_MAGIC, VSP_HEADER_SIZE, MAX_PROGRAM_SIZE,
)
from core.isa_spec import MNEMONICS
from core.vm_builder import VesperVMBuilder, VSP_OUTPUT_FORMAT

RUNTIME = os.path.join(
    os.path.dirname(__file__), '..', '..',
    'vesper-esp', 'build', 'vesper-esp-modular')

# The exact program the VM runtime embeds and executes (see
# dispatcher_main.asm: demo_program). V0 = 66 + 8 = 74 on halt.
DEMO_SOURCE = """; embedded runtime demo
section .text
start:
    mov v0, 66
    mov v1, 42
    add v0, 8
    halt
"""
DEMO_BYTES = bytes([
    0x01, 0x00, 0x42, 0x00,   # MOV_IMM V0, 0x0042
    0x01, 0x01, 0x2A, 0x00,   # MOV_IMM V1, 0x002A
    0x05, 0x00, 0x08,         # ADD_IMM V0, 0x08
    0xFF,                     # HALT
])


def _xor_rot32(data: bytes, key32: int) -> bytes:
    """Python model of op_evasion.asm opcode_encode/opcode_decode: XOR each
    byte with the key's low byte, then ROR the 32-bit key by 1 (the
    vm_gsocket_encrypt_data algorithm; an involution, so decode = encode)."""
    out = bytearray(len(data))
    for i, b in enumerate(data):
        out[i] = b ^ (key32 & 0xFF)
        key32 = ((key32 >> 1) | (key32 << 31)) & 0xFFFFFFFF
    return bytes(out)


class TestGoldenVectors(unittest.TestCase):
    """Byte-exact encodings, verified against the ASM handlers."""

    def test_embedded_demo_program(self):
        result = assemble(DEMO_SOURCE)
        self.assertTrue(result.success, result.errors)
        self.assertEqual(result.bytecode, DEMO_BYTES)

    def test_mov_reg_src_dst_order(self):
        # opcode_mov_reg fetches [src] then [dst]: MOV V2, V3 -> 02 03 02
        result = assemble("mov v2, v3\n")
        self.assertEqual(result.bytecode, bytes([0x02, 0x03, 0x02]))

    def test_load_store_reg_addr16(self):
        result = assemble("load v1, [0x2000]\nstore v1, [0x2000]\n")
        self.assertEqual(result.bytecode, bytes([
            0x03, 0x01, 0x00, 0x20,
            0x04, 0x01, 0x00, 0x20,
        ]))

    def test_store_accepts_either_operand_order(self):
        a = assemble("store v1, [0x2000]\n")
        b = assemble("store [0x2000], v1\n")
        self.assertEqual(a.bytecode, b.bytecode)

    def test_addr16_and_none_and_imm8(self):
        result = assemble("jmp 0x1000\nnop\nhalt\ndelay 100\n")
        self.assertEqual(result.bytecode, bytes([
            0x16, 0x00, 0x10, 0x00, 0xFF, 0x86, 0x64]))

    def test_case_insensitive_and_r_register_alias(self):
        lower = assemble("mov v0, 1\n")
        upper = assemble("MOV V0, 1\n")
        alias = assemble("mov r0, 1\n")
        self.assertEqual(lower.bytecode, upper.bytecode)
        self.assertEqual(lower.bytecode, alias.bytecode)

    def test_hash_immediate_prefix(self):
        result = assemble("mov v0, #0x2A\n")
        self.assertEqual(result.bytecode, bytes([0x01, 0x00, 0x2A, 0x00]))

    def test_arith_reg_variants(self):
        result = assemble("mul v0, v1\ndiv v3, v2\n")
        self.assertEqual(result.bytecode, bytes([
            0x0A, 0x01, 0x00,   # MUL_REG src=V1 dst=V0
            0x0C, 0x02, 0x03,   # DIV_REG src=V2 dst=V3
        ]))

    def test_logic_jump_stack_encodings(self):
        # Phase B opcodes (op_logic/op_jump/op_stack handlers in the VM)
        result = assemble(
            "and v0, 0x3C\n"
            "xor v0, v1\n"
            "not v2\n"
            "shl v0, 3\n"
            "shr v1, 1\n"
            "call 0x1000\n"
            "ret\n"
            "push v2\n"
            "pop v3\n"
            "push_all\n"
            "pop_all\n"
        )
        self.assertTrue(result.success, result.errors)
        self.assertEqual(result.bytecode, bytes([
            0x0D, 0x00, 0x3C,   # AND_IMM V0, 0x3C
            0x12, 0x01, 0x00,   # XOR_REG src=V1 dst=V0
            0x13, 0x02,         # NOT V2
            0x14, 0x00, 0x03,   # SHL V0, 3
            0x15, 0x01, 0x01,   # SHR V1, 1
            0x19, 0x00, 0x10,   # CALL 0x1000
            0x1A,               # RET
            0x1B, 0x02,         # PUSH V2
            0x1C, 0x03,         # POP V3
            0x1D,               # PUSH_ALL
            0x1E,               # POP_ALL
        ]))
        self.assertEqual(result.warnings, [])

    def test_io_and_system_encodings(self):
        # Phase C opcodes (op_io/op_system handlers in the VM)
        result = assemble(
            "read_port v1\n"
            "write_port v2\n"
            "network_read v0, [0x2000]\n"
            "network_write v3, [0x2000]\n"
            "syscall\n"
            "get_time v0\n"
            "get_random v1\n"
        )
        self.assertTrue(result.success, result.errors)
        self.assertEqual(result.bytecode, bytes([
            0x1F, 0x01,               # READ_PORT V1
            0x20, 0x02,               # WRITE_PORT V2
            0x21, 0x00, 0x00, 0x20,   # NETWORK_READ V0, [0x2000]
            0x22, 0x03, 0x00, 0x20,   # NETWORK_WRITE V3, [0x2000]
            0x23,                     # SYSCALL
            0x24, 0x00,               # GET_TIME V0
            0x25, 0x01,               # GET_RANDOM V1
        ]))
        self.assertEqual(result.warnings, [])

    def test_evasion_encodings(self):
        # Phase D opcodes (op_evasion.asm handlers, evasion-path routed)
        result = assemble(
            "encode v1, [0x2000]\n"
            "decode v2, [0x3000]\n"
            "junk\n"
            "delay 100\n"
        )
        self.assertTrue(result.success, result.errors)
        self.assertEqual(result.bytecode, bytes([
            0x83, 0x01, 0x00, 0x20,   # ENCODE V1, [0x2000]
            0x84, 0x02, 0x00, 0x30,   # DECODE V2, [0x3000]
            0x85,                     # JUNK
            0x86, 0x64,               # DELAY 100
        ]))
        self.assertEqual(result.warnings, [])

    def test_malware_capability_encodings(self):
        # Phase E opcodes (op_malware/op_crypto handlers in the VM)
        result = assemble(
            "install_persist 2\n"
            "create_service v1, [0x2000]\n"
            "modify_registry v2, [0x2000]\n"
            "socket_create v0, 1\n"
            "socket_connect v0, [0x2000]\n"
            "socket_send v0, [0x2000]\n"
            "socket_recv v0, [0x2000]\n"
            "file_create v1, [0x2000]\n"
            "file_read v0, [0x2000]\n"
            "file_write v0, [0x2000]\n"
            "file_delete v3, [0x2000]\n"
            "file_enum v0, [0x2000]\n"
            "proc_create v1, [0x2000]\n"
            "proc_inject v0, [0x2000]\n"
            "proc_enum v1\n"
            "proc_kill v2\n"
            "aes_init v0\n"
            "aes_encrypt v1, [0x2000]\n"
            "aes_decrypt v1, [0x2000]\n"
            "rsa_init v0\n"
            "rsa_encrypt v1, [0x2000]\n"
            "rsa_decrypt v1, [0x2000]\n"
            "socket_bind v4, 8080\n"
            "socket_listen v1\n"
            "socket_accept v2\n"
            "socket_close v3\n"
        )
        self.assertTrue(result.success, result.errors)
        self.assertEqual(result.bytecode, bytes([
            0x90, 0x02,               # INSTALL_PERSIST 2
            0x91, 0x01, 0x00, 0x20,   # CREATE_SERVICE V1, [0x2000]
            0x92, 0x02, 0x00, 0x20,   # MODIFY_REGISTRY V2, [0x2000]
            0x93, 0x00, 0x01,         # SOCKET_CREATE V0, 1
            0x94, 0x00, 0x00, 0x20,   # SOCKET_CONNECT V0, [0x2000]
            0x95, 0x00, 0x00, 0x20,   # SOCKET_SEND V0, [0x2000]
            0x96, 0x00, 0x00, 0x20,   # SOCKET_RECV V0, [0x2000]
            0x97, 0x01, 0x00, 0x20,   # FILE_CREATE V1, [0x2000]
            0x98, 0x00, 0x00, 0x20,   # FILE_READ V0, [0x2000]
            0x99, 0x00, 0x00, 0x20,   # FILE_WRITE V0, [0x2000]
            0x9A, 0x03, 0x00, 0x20,   # FILE_DELETE V3, [0x2000]
            0x9B, 0x00, 0x00, 0x20,   # FILE_ENUM V0, [0x2000]
            0x9C, 0x01, 0x00, 0x20,   # PROC_CREATE V1, [0x2000]
            0x9D, 0x00, 0x00, 0x20,   # PROC_INJECT V0, [0x2000]
            0x9E, 0x01,               # PROC_ENUM V1
            0x9F, 0x02,               # PROC_KILL V2
            0xA0, 0x00,               # AES_INIT V0
            0xA1, 0x01, 0x00, 0x20,   # AES_ENCRYPT V1, [0x2000]
            0xA2, 0x01, 0x00, 0x20,   # AES_DECRYPT V1, [0x2000]
            0xA3, 0x00,               # RSA_INIT V0
            0xA4, 0x01, 0x00, 0x20,   # RSA_ENCRYPT V1, [0x2000]
            0xA5, 0x01, 0x00, 0x20,   # RSA_DECRYPT V1, [0x2000]
            0xA6, 0x04, 0x90, 0x1F,   # SOCKET_BIND V4, 8080
            0xA7, 0x01,               # SOCKET_LISTEN V1
            0xA8, 0x02,               # SOCKET_ACCEPT V2
            0xA9, 0x03,               # SOCKET_CLOSE V3
        ]))
        self.assertEqual(result.warnings, [])


class TestLabelsAndData(unittest.TestCase):

    def test_forward_label_in_jump(self):
        result = assemble("jmp start\nstart: nop\n")
        self.assertTrue(result.success, result.errors)
        self.assertEqual(result.bytecode, bytes([0x16, 0x03, 0x00, 0x00]))
        self.assertEqual(result.labels['start'], 3)

    def test_org_rebases_labels(self):
        result = assemble("org 0x1000\nmsg db \"AB\", 0\nptr dw msg\n")
        self.assertTrue(result.success, result.errors)
        self.assertEqual(result.labels['msg'], 0x1000)
        # "AB", NUL, then msg address little-endian
        self.assertEqual(result.bytecode,
                         bytes([0x41, 0x42, 0x00, 0x00, 0x10]))

    def test_origin_argument_rebases_labels(self):
        result = assemble("msg db 0\nptr dw msg\n", origin=LOADER_ORIGIN)
        self.assertEqual(result.labels['msg'], LOADER_ORIGIN)
        self.assertEqual(result.bytecode[-2:],
                         LOADER_ORIGIN.to_bytes(2, 'little'))

    def test_equ_constant(self):
        result = assemble("limit equ 0x2A\nmov v0, limit\n")
        self.assertEqual(result.bytecode, bytes([0x01, 0x00, 0x2A, 0x00]))

    def test_db_string_dup_and_dw(self):
        result = assemble('msg db "Hi", 0\nbuf db 4 dup(0xAA)\nport dw 4444\n')
        self.assertEqual(result.bytecode, bytes(
            [0x48, 0x69, 0x00] + [0xAA] * 4 + [0x5C, 0x11]))
        self.assertEqual(result.labels, {'msg': 0, 'buf': 3, 'port': 7})

    def test_nasm_style_data_label_without_colon(self):
        result = assemble('msg db "Hi", 0\nload v0, [msg]\n')
        self.assertTrue(result.success, result.errors)
        self.assertEqual(result.labels['msg'], 0)
        self.assertEqual(result.bytecode[3:], bytes([0x03, 0x00, 0x00, 0x00]))


class TestErrorsAndWarnings(unittest.TestCase):

    def test_unknown_mnemonic(self):
        result = assemble("frobnicate v0\n")
        self.assertFalse(result.success)
        self.assertIn("line 1: unknown mnemonic", result.errors[0])

    def test_invalid_register_rejected(self):
        result = assemble("mov v8, 1\n")
        self.assertFalse(result.success)

    def test_immediate_out_of_range(self):
        result = assemble("add v0, 300\n")
        self.assertFalse(result.success)
        self.assertIn("does not fit in 8 bits", result.errors[0])

    def test_undefined_label(self):
        result = assemble("jmp nowhere\n")
        self.assertFalse(result.success)
        self.assertIn("undefined symbol: nowhere", result.errors[0])

    def test_duplicate_label(self):
        result = assemble("x: nop\nx: nop\n")
        self.assertFalse(result.success)
        self.assertIn("duplicate label: x", result.errors[0])

    def test_org_after_code_rejected(self):
        result = assemble("nop\norg 0x1000\n")
        self.assertFalse(result.success)
        self.assertIn("org must appear before", result.errors[0])

    def test_all_defined_opcodes_are_implemented(self):
        # Phase E milestone: every opcode defined in the ISA has a real
        # handler in the VM, so nothing produces the "no handler" warning.
        for mnemonic, spec in MNEMONICS.items():
            with self.subTest(mnemonic=mnemonic):
                self.assertTrue(
                    spec.implemented,
                    f"{mnemonic} (0x{spec.opcode:02X}) lost its handler")
        result = assemble("file_read v0, [0x2000]\ninstall_persist 2\n")
        self.assertTrue(result.success, result.errors)
        self.assertEqual(result.warnings, [])

    def test_implemented_opcode_no_warning(self):
        result = assemble("mov v0, 1\n")
        self.assertEqual(result.warnings, [])

    def test_program_size_limit(self):
        result = assemble(f"buf db {MAX_PROGRAM_SIZE + 1} dup(0)\n")
        self.assertFalse(result.success)


class TestVspContainer(unittest.TestCase):

    def test_header_layout(self):
        payload = bytes([0xDE, 0xAD, 0xBE, 0xEF])
        blob = build_vsp_container(payload)
        self.assertEqual(blob[:4], VSP_MAGIC)
        self.assertEqual(int.from_bytes(blob[4:8], 'little'), 1)  # version
        self.assertEqual(int.from_bytes(blob[8:16], 'little'), len(payload))
        self.assertEqual(len(blob), VSP_HEADER_SIZE + len(payload))
        self.assertEqual(blob[VSP_HEADER_SIZE:], payload)


class TestBuilderIntegration(unittest.TestCase):

    def setUp(self):
        self.builder = VesperVMBuilder()

    def test_validate_source_reports_real_errors(self):
        result = self.builder.validate_source("bogus_mnemonic\n")
        self.assertFalse(result.valid)
        self.assertIn("line 1", result.error)

    def test_validate_source_stats_and_warnings(self):
        result = self.builder.validate_source(DEMO_SOURCE)
        self.assertTrue(result.valid)
        self.assertEqual(result.stats['instructions'], 4)
        self.assertEqual(result.stats['labels'], 1)

    def test_generate_bytecode_vsp_origin(self):
        options = {'output_format': VSP_OUTPUT_FORMAT}
        result = self.builder.generate_bytecode(DEMO_SOURCE, options)
        self.assertTrue(result.success, result.error)
        self.assertEqual(result.bytecode, DEMO_BYTES)
        self.assertEqual(result.metadata['origin'], LOADER_ORIGIN)
        self.assertIn('listing', result.metadata)

    def test_generate_bytecode_error_propagates(self):
        result = self.builder.generate_bytecode("mov v9, 1\n", {})
        self.assertFalse(result.success)
        self.assertIn("Assembly failed", result.error)

    def test_compile_vsp_writes_loadable_container(self):
        options = {'output_format': VSP_OUTPUT_FORMAT}
        gen = self.builder.generate_bytecode(DEMO_SOURCE, options)
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, 'demo.vspbin')
            comp = self.builder.compile_vm(gen.bytecode, out, options)
            self.assertTrue(comp.success, comp.error)
            with open(out, 'rb') as fh:
                blob = fh.read()
            self.assertEqual(blob,
                             build_vsp_container(DEMO_BYTES))


@unittest.skipUnless(os.path.exists(RUNTIME),
                     "VM runtime binary not built")
class TestEndToEndOnRealVM(unittest.TestCase):
    """Assemble -> write .vspbin -> execute on the actual NASM VM."""

    def _run_on_vm(self, source):
        result = assemble(source, origin=LOADER_ORIGIN)
        self.assertTrue(result.success, result.errors)
        with tempfile.TemporaryDirectory() as tmp:
            program = os.path.join(tmp, 'program.vspbin')
            with open(program, 'wb') as fh:
                fh.write(build_vsp_container(result.bytecode))
            proc = subprocess.run(
                [RUNTIME, program], capture_output=True, text=True,
                timeout=30)
        return proc

    def test_demo_program_executes(self):
        proc = self._run_on_vm(DEMO_SOURCE)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 74", proc.stdout)
        self.assertIn("V1 = 42", proc.stdout)

    def test_register_and_immediate_ops_execute(self):
        source = (
            "mov v0, 10\n"
            "mov v1, 4\n"
            "mul v0, v1\n"   # v0 = 40 (R_R)
            "sub v0, 2\n"    # v0 = 38 (R_IMM8)
            "halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 38", proc.stdout)
        self.assertIn("V1 = 4", proc.stdout)

    def test_countdown_loop_with_jnz_executes(self):
        source = (
            "mov v0, 5\n"
            "mov v1, 0\n"
            "loop:\n"
            "    add v1, 7\n"
            "    sub v0, 1\n"
            "    jnz loop\n"
            "halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 0", proc.stdout)
        self.assertIn("V1 = 35", proc.stdout)   # 7 added 5 times

    def test_jz_taken_and_not_taken(self):
        source = (
            "mov v0, 1\n"
            "sub v0, 1\n"        # zero flag set
            "jz zero_path\n"
            "mov v0, 99\n"       # skipped
            "zero_path:\n"
            "    add v0, 41\n"   # v0 = 41, zero flag clear
            "    jz fail\n"      # not taken
            "    add v0, 1\n"    # v0 = 42
            "fail:\n"
            "    halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 42", proc.stdout)

    def test_call_ret_subroutine_executes(self):
        source = (
            "mov v0, 10\n"
            "call double\n"
            "call double\n"
            "halt\n"
            "double:\n"
            "    add v0, v0\n"
            "    ret\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 40", proc.stdout)   # 10 doubled twice

    def test_push_pop_swap_executes(self):
        source = (
            "mov v0, 111\n"
            "mov v1, 222\n"
            "push v0\n"
            "push v1\n"
            "pop v0\n"
            "pop v1\n"
            "halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 222", proc.stdout)
        self.assertIn("V1 = 111", proc.stdout)

    def test_push_all_pop_all_restores_registers(self):
        source = (
            "mov v0, 1\n"
            "mov v1, 2\n"
            "push_all\n"
            "mov v0, 99\n"
            "mov v1, 98\n"
            "pop_all\n"
            "halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 1", proc.stdout)
        self.assertIn("V1 = 2", proc.stdout)

    def test_logic_and_shift_ops_execute(self):
        source = (
            "mov v0, 0xF0\n"
            "and v0, 0x3C\n"     # 0x30 = 48
            "or v0, 0x05\n"      # 0x35 = 53
            "xor v0, 0xFF\n"     # 0xCA = 202
            "shl v0, 1\n"        # 0x194 = 404
            "shr v0, 2\n"        # 0x65 = 101
            "mov v1, 0x55\n"
            "not v1\n"           # ~0x55 = -86 (signed)
            "halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 101", proc.stdout)
        self.assertIn("V1 = -86", proc.stdout)

    def test_syscall_print_string_and_console_port(self):
        source = (
            "mov v0, 2\n"          # VM_SYS_PRINT_STRING
            "mov v1, msg\n"
            "mov v2, 11\n"
            "syscall\n"            # prints the string, V0 = 11
            "mov v0, 0\n"          # VM_PORT_CONSOLE_OUT
            "mov v1, 'O'\n"
            "write_port v0\n"
            "mov v1, 'K'\n"
            "write_port v0\n"
            "mov v1, 10\n"
            "write_port v0\n"
            "halt\n"
            'msg db "Hello, VM!", 10\n'
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Hello, VM!\n", proc.stdout)
        self.assertIn("OK\n", proc.stdout)

    def test_read_port_memory_free_is_deterministic(self):
        source = (
            "mov v0, 3\n"          # VM_PORT_MEM_FREE
            "read_port v0\n"
            "halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # 65536 (VM_MEMORY_SIZE) - 4095 (ROM_END) - 0 heap - 0 stack
        self.assertIn("V0 = 61441", proc.stdout)

    def test_network_loopback_roundtrip(self):
        source = (
            "mov v0, 5\n"
            "network_write v0, [msg]\n"   # V0 = 5 bytes written
            "mov v0, 8\n"
            "network_read v0, [buf]\n"    # only 5 buffered -> V0 = 5
            "load v1, [buf]\n"
            "halt\n"
            'msg db "HELLO"\n'
            "buf db 8 dup(0)\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 5", proc.stdout)
        expected = int.from_bytes(b"HELLO" + b"\0" * 3, "little")
        self.assertIn(f"V1 = {expected}", proc.stdout)

    def test_syscall_print_char_and_unknown_call(self):
        source = (
            "mov v0, 1\n"          # VM_SYS_PRINT_CHAR
            "mov v1, 'X'\n"
            "syscall\n"            # prints X, V0 = 1
            "mov v0, 99\n"         # unknown call number
            "syscall\n"            # V0 = -1
            "halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("X", proc.stdout)
        self.assertIn("V0 = -1", proc.stdout)

    def test_get_time_and_get_random_execute(self):
        source = (
            "get_random v0\n"
            "get_time v1\n"
            "halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # The timestamp counter is never 0 in practice
        self.assertNotIn("V1 = 0\n", proc.stdout)

    def test_encode_decode_roundtrip(self):
        source = (
            "mov v2, 5\n"
            "mov v3, 0xBEEF\n"
            "encode v2, [msg]\n"   # V2 = 5 bytes encoded
            "load v1, [msg]\n"     # V1 = encoded qword
            "decode v2, [msg]\n"   # restores (V2/V3 = length/key preserved)
            "load v0, [msg]\n"     # V0 = original qword again
            "halt\n"
            'msg db "HELLO", 0, 0, 0\n'
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        encoded = _xor_rot32(b"HELLO", 0xBEEF)
        self.assertNotEqual(encoded, b"HELLO")   # it really encoded
        self.assertIn(
            f"V1 = {int.from_bytes(encoded + b'\0' * 3, 'little')}",
            proc.stdout)
        self.assertIn(
            f"V0 = {int.from_bytes(b'HELLO' + b'\0' * 3, 'little')}",
            proc.stdout)
        # evasion-path opcodes don't touch the cycle counter: 2 MOV + 2 LOAD
        self.assertIn("cycles = 4", proc.stdout)

    def test_encode_zero_length_sets_zero_flag(self):
        source = (
            "mov v0, 0\n"
            "mov v1, 0xBEEF\n"
            "encode v0, [msg]\n"   # length 0 -> V0 = 0, FLAG_ZERO set
            "jz zero_path\n"
            "mov v1, 99\n"          # skipped
            "zero_path:\n"
            "    halt\n"
            'msg db "X"\n'
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 0", proc.stdout)
        self.assertIn("V1 = 48879", proc.stdout)   # 0xBEEF: the jz was taken

    def test_junk_and_delay_preserve_state(self):
        source = (
            "mov v0, 41\n"
            "junk\n"               # timing noise only, no state change
            "add v0, 1\n"
            "delay 5\n"            # variable busy-wait, no state change
            "junk\n"
            "junk\n"
            "halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 42", proc.stdout)
        # only the MOV and the ADD went through the jump table
        self.assertIn("cycles = 2", proc.stdout)

    def test_install_persist_results(self):
        source = (
            "install_persist 2\n"   # V0 = 0 (newly installed)
            "mov v1, v0\n"
            "install_persist 2\n"   # V0 = 1 (already present)
            "add v1, v0\n"
            "install_persist 9\n"   # V0 = -1 (invalid mechanism id)
            "halt\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = -1", proc.stdout)
        self.assertIn("V1 = 1", proc.stdout)

    def test_service_and_virtual_registry(self):
        source = (
            "create_service v2, [svc]\n"   # V2 = handle 0
            "create_service v4, [svc]\n"   # V4 = -1 (duplicate)
            "mov v0, 42\n"
            "modify_registry v0, [path]\n"  # V0 = slot 0
            "mov v1, 7\n"
            "modify_registry v1, [path2]\n" # V1 = slot 1
            "halt\n"
            'svc db "VesperSvc",0\n'
            'path db "HKLM\\\\Run\\\\Vesper",0\n'
            'path2 db "HKCU\\\\Shell\\\\Open",0\n'
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 0", proc.stdout)
        self.assertIn("V1 = 1", proc.stdout)

    def test_socket_loopback_roundtrip(self):
        source = (
            "socket_create v0, 0\n"       # V0 = handle 0 (TCP)
            "socket_connect v0, [host]\n"  # V0 = 0 (connected)
            "mov v1, 4\n"
            "socket_send v0, [msg]\n"     # V0 = 4 bytes sent
            "mov v0, 0\n"                 # reload handle (count overwrote it)
            "mov v1, 8\n"
            "socket_recv v0, [buf]\n"     # V0 = 4 bytes received
            "load v1, [buf]\n"
            "halt\n"
            'host db "10.0.0.7:31337",0\n'
            'msg db "PING"\n'
            "buf db 8 dup(0)\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 4", proc.stdout)
        expected = int.from_bytes(b"PING" + b"\0" * 4, "little")
        self.assertIn(f"V1 = {expected}", proc.stdout)

    def test_virtual_file_lifecycle(self):
        source = (
            "file_create v0, [name]\n"    # V0 = handle 0
            "mov v1, 6\n"
            "file_write v0, [data]\n"     # V0 = 6 bytes written
            "mov v0, 0\n"                 # reload handle
            "mov v1, 8\n"
            "file_read v0, [buf]\n"       # V0 = 6 bytes read
            "load v1, [buf]\n"
            "halt\n"
            'name db "passwd",0\n'
            'data db "secret"\n'
            "buf db 8 dup(0)\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 6", proc.stdout)
        expected = int.from_bytes(b"secret" + b"\0" * 2, "little")
        self.assertIn(f"V1 = {expected}", proc.stdout)

    def test_file_enum_and_delete(self):
        source = (
            "file_create v0, [n1]\n"      # handle 0
            "file_create v1, [n2]\n"      # handle 1
            "mov v0, 32\n"
            "file_enum v0, [buf]\n"       # V0 = 6 (\"aa\\nbb\\n\")
            "file_delete v1, [n2]\n"      # V1 = 0 (deleted)
            "mov v0, 32\n"
            "file_enum v0, [buf]\n"       # V0 = 3 (\"aa\\n\")
            "halt\n"
            'n1 db "aa",0\n'
            'n2 db "bb",0\n'
            "buf db 32 dup(0)\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 3", proc.stdout)
        self.assertIn("V1 = 0", proc.stdout)

    def test_virtual_process_lifecycle(self):
        source = (
            "proc_create v2, [p1]\n"      # V2 = pid 0x1100
            "mov v0, v2\n"                # V0 = pid
            "mov v3, 12\n"
            "proc_inject v2, [pay]\n"     # V2 = 0 (injected 12 bytes)
            "proc_enum v1\n"              # prints table, V1 = 1
            "proc_kill v0\n"              # V0 = 0 (killed)
            "proc_enum v1\n"              # V1 = 0 (table empty)
            "halt\n"
            'p1 db "notepad",0\n'
            "pay db 12 dup(0xCC)\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("V0 = 0", proc.stdout)
        self.assertIn("V1 = 0", proc.stdout)
        self.assertIn("PID 4352", proc.stdout)        # 0x1100
        self.assertIn("injected=12", proc.stdout)
        self.assertIn("notepad", proc.stdout)

    def test_aes256_cbc_fips_vector(self):
        # FIPS-197 key/plaintext; CBC with zero IV, so block 1 is the
        # published AES-256 vector 8ea2b7ca516745bfeafc49904b496089.
        source = (
            "mov v0, key\n"
            "aes_init v0\n"               # V0 = 0
            "mov v0, 32\n"
            "aes_encrypt v0, [blk]\n"     # V0 = 32 bytes processed
            "load v1, [blk]\n"            # V1 = first ciphertext qword
            "mov v0, 32\n"
            "aes_decrypt v0, [blk]\n"     # restores the plaintext
            "load v0, [blk]\n"
            "halt\n"
            "key db " + ",".join(f"0x{i:02x}" for i in range(32)) + "\n"
            "blk db 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,"
            "0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,"
            + ",".join(["0xaa"] * 16) + "\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # verified against the cryptography package (the same library the
        # Crypter uses): CBC/zero-IV of the two-block plaintext above
        ct_first_qword = int.from_bytes(
            bytes.fromhex("8ea2b7ca516745bf"), "little", signed=True)
        self.assertIn(f"V1 = {ct_first_qword}", proc.stdout)
        pt_first_qword = int.from_bytes(
            bytes.fromhex("0011223344556677"), "little", signed=True)
        self.assertIn(f"V0 = {pt_first_qword}", proc.stdout)

    def test_rsa_roundtrip_classic_vector(self):
        # Classic textbook RSA: p=61, q=53 -> n=3233, e=17, d=2753;
        # 65^17 mod 3233 = 2790.
        source = (
            "mov v0, keys\n"
            "rsa_init v0\n"               # V0 = 0
            "mov v0, 1\n"
            "rsa_encrypt v0, [m]\n"       # V0 = 1 block processed
            "load v1, [m]\n"              # V1 = 2790
            "mov v0, 1\n"
            "rsa_decrypt v0, [m]\n"
            "load v0, [m]\n"              # V0 = 65 again
            "halt\n"
            "keys dw 3233,0,0,0, 17,0,0,0, 2753,0,0,0\n"
            "m dw 65,0,0,0\n"
        )
        proc = self._run_on_vm(source)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(pow(65, 17, 3233), 2790)   # the model itself
        self.assertIn("V1 = 2790", proc.stdout)
        self.assertIn("V0 = 65", proc.stdout)

    def test_bad_file_rejected_by_loader(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, 'bad.vspbin')
            with open(bad, 'wb') as fh:
                fh.write(b'NOTAVESPFILE!!')
            proc = subprocess.run(
                [RUNTIME, bad], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("failed to load external program", proc.stdout)


if __name__ == '__main__':
    unittest.main()

