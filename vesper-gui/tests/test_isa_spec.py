"""
Drift tests for the Vesper ISA specification.

isa_spec.py is the single source of truth for the Python tooling; the NASM
VM's source of truth is isa_config.asm plus the dispatcher's jump table.
These tests parse the ASM sources and fail if the two ever drift apart.

Run with: python3 -m unittest discover -s tests -v
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core import isa_spec
from core.opcode_definitions import OPCODE_DEFINITIONS, get_opcode_info

# vesper-gui/tests -> repo root -> vesper-esp ASM sources
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
ISA_CONFIG = os.path.join(
    REPO_ROOT, 'vesper-esp', 'src', 'vm', 'modules', 'config',
    'isa_config.asm')
DISPATCHER = os.path.join(
    REPO_ROOT, 'vesper-esp', 'src', 'vm', 'modules', 'dispatcher_main.asm')

DEFINE_RE = re.compile(r'^\s*%define\s+OP_(\w+)\s+(0x[0-9A-Fa-f]+)')
TABLE_RE = re.compile(r'^\s*dq\s+(\w+)\s*;\s*(0x[0-9A-Fa-f]+)')


def parse_isa_config(path):
    """{mnemonic: opcode} from every %define OP_* in isa_config.asm"""
    defines = {}
    with open(path, 'r') as f:
        for line in f:
            m = DEFINE_RE.match(line)
            if m:
                name, value = m.groups()
                defines[name] = int(value, 16)
    return defines


def parse_jump_table(path):
    """{opcode: handler} for every wired (non-zero) jump-table entry"""
    wired = {}
    with open(path, 'r') as f:
        for line in f:
            m = TABLE_RE.match(line)
            if m:
                handler, value = m.groups()
                if handler != '0':
                    wired[int(value, 16)] = handler
    return wired


@unittest.skipUnless(os.path.exists(ISA_CONFIG),
                     'vesper-esp ASM tree not available')
class TestIsaConfigDrift(unittest.TestCase):
    """isa_spec.py must match isa_config.asm exactly"""

    @classmethod
    def setUpClass(cls):
        cls.defines = parse_isa_config(ISA_CONFIG)

    def test_every_asm_define_is_in_spec(self):
        for name, value in self.defines.items():
            with self.subTest(define=name):
                self.assertIn(name, isa_spec.MNEMONICS,
                              f'OP_{name} missing from isa_spec.py')
                self.assertEqual(isa_spec.MNEMONICS[name].opcode, value,
                                 f'OP_{name} value mismatch')

    def test_every_spec_instruction_is_in_asm(self):
        for spec in isa_spec.INSTRUCTIONS:
            with self.subTest(mnemonic=spec.mnemonic):
                self.assertIn(spec.mnemonic, self.defines,
                              f'{spec.mnemonic} missing from isa_config.asm')
                self.assertEqual(self.defines[spec.mnemonic], spec.opcode)

    def test_opcode_values_are_unique(self):
        values = [i.opcode for i in isa_spec.INSTRUCTIONS]
        self.assertEqual(len(values), len(set(values)))


@unittest.skipUnless(os.path.exists(DISPATCHER),
                     'vesper-esp ASM tree not available')
class TestJumpTableDrift(unittest.TestCase):
    """The dispatcher's wired jump-table entries must match the spec's
    implemented, non-evasion handlers (evasion opcodes are routed through
    the unknown-opcode path instead of the table)."""

    @classmethod
    def setUpClass(cls):
        cls.wired = parse_jump_table(DISPATCHER)

    def test_wired_handlers_match_spec(self):
        expected = {i.opcode: i.handler for i in isa_spec.INSTRUCTIONS
                    if i.implemented and i.category != 'Evasion'}
        self.assertEqual(self.wired, expected)

    def test_evasion_opcodes_are_not_table_wired(self):
        for spec in isa_spec.INSTRUCTIONS:
            if spec.category == 'Evasion':
                self.assertNotIn(spec.opcode, self.wired)


class TestSpecInternals(unittest.TestCase):
    """Spec self-consistency (no ASM tree needed - runs anywhere)"""

    EXPECTED_IMPLEMENTED = (
        set(range(0x00, 0x26)) | {0xFF} |
        set(range(0x80, 0x8E)) |
        set(range(0x90, 0xAA)))

    def test_implemented_set(self):
        self.assertEqual(isa_spec.IMPLEMENTED_OPCODES,
                         self.EXPECTED_IMPLEMENTED)

    def test_implemented_instructions_have_handlers(self):
        for spec in isa_spec.INSTRUCTIONS:
            if spec.implemented:
                self.assertTrue(spec.handler, spec.mnemonic)

    def test_encodings_are_known(self):
        for spec in isa_spec.INSTRUCTIONS:
            self.assertIn(spec.encoding, isa_spec.ENCODING_FORMATS,
                          spec.mnemonic)

    def test_categories_derived_correctly(self):
        for category, opcodes in isa_spec.INSTRUCTION_CATEGORIES.items():
            for opcode in opcodes:
                self.assertEqual(isa_spec.OPCODES[opcode].category, category)


class TestLegacyShim(unittest.TestCase):
    """opcode_definitions.py must project the spec losslessly"""

    def test_shim_matches_spec(self):
        self.assertEqual(len(OPCODE_DEFINITIONS), len(isa_spec.INSTRUCTIONS))
        for spec in isa_spec.INSTRUCTIONS:
            entry = OPCODE_DEFINITIONS[spec.opcode]
            self.assertEqual(entry['name'], spec.mnemonic)
            self.assertEqual(entry['encoding'], spec.encoding)
            self.assertEqual(entry['implemented'], spec.implemented)

    def test_get_opcode_info_unknown(self):
        info = get_opcode_info(0xFE)  # reserved, undefined
        self.assertEqual(info['name'], 'UNKNOWN_FE')
        self.assertFalse(info['implemented'])

    def test_real_opcode_values(self):
        # Regression: the old fictional table had MOV=0x18, evasion at 0xE0+
        self.assertEqual(get_opcode_info(0x01)['name'], 'MOV_IMM')
        self.assertEqual(get_opcode_info(0x87)['name'], 'CHECK_DEBUG')
        self.assertEqual(get_opcode_info(0xFF)['name'], 'HALT')


if __name__ == '__main__':
    unittest.main()
