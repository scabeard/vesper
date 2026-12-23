"""
Drift tests for the examples/ curriculum.

Every .vsp example must assemble cleanly with the real assembler (origin
0x1000, the VM loader address). When the VM runtime binary is available,
each example is also executed and its console output checked against the
expected markers documented in examples/README.md - so the teaching
material can never silently drift from the ISA or the VM.

Run with: python3 -m unittest discover -s tests -v
"""

import os
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core.assembler import assemble, LOADER_ORIGIN

# vesper-gui/tests -> repo root -> examples/
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
EXAMPLES_DIR = os.path.join(REPO_ROOT, 'examples')
VM_BINARY = os.path.join(
    REPO_ROOT, 'vesper-esp', 'build', 'vesper-esp-modular')

# Expected stdout markers per example (from examples/README.md). Programs
# not listed here only need to exit cleanly.
EXPECTED_OUTPUT = {
    '01_encoding_showcase.vsp': ['V0 = 74'],
    '02_data_movement.vsp': ['Y'],
    '03_countdown_loop.vsp': ['V0 = 0', 'V1 = 35'],
    '04_logic_flags.vsp': ['OK'],
    '05_subroutines_stack.vsp': ['OK'],
    '06_hello_vm.vsp': ['Hello, VM!'],
    '07_virtual_ports.vsp': ['OK'],
    '08_loopback_nic.vsp': ['PING'],
    '09_self_decoding.vsp': ['Hello, VM!'],
    '10_timing_noise.vsp': ['OK'],
    '11_vfs_demo.vsp': ['HELLO', 'note.txt', 'OK'],
    '12_loopback_c2.vsp': ['PING'],
    '13_persistence.vsp': ['OK'],
    '14_process_table.vsp': ['explorer.exe', 'OK'],
    '15_aes_roundtrip.vsp': ['AES-256-CBC DEMO | ROUNDTRIP OK!'],
    '16_rsa_math.vsp': ['Y'],
    '17_killchain_capstone.vsp': ['BANK42$$', 'EXFIL COMPLETE'],
    '18_payload_secret.vsp': ['SELF-DECRYPTING'],
    'template_annotated.vsp': ['OK', 'Y'],
}

PACKER = os.path.join(EXAMPLES_DIR, 'pack_selfdecrypt.py')
PAYLOAD_18 = os.path.join(EXAMPLES_DIR, '18_payload_secret.vsp')


def example_sources():
    return sorted(f for f in os.listdir(EXAMPLES_DIR) if f.endswith('.vsp'))


@unittest.skipUnless(os.path.isdir(EXAMPLES_DIR),
                     'examples/ directory not available')
class TestExamplesAssemble(unittest.TestCase):
    """Every example must assemble without errors or warnings."""

    def test_examples_exist(self):
        self.assertGreaterEqual(len(example_sources()), 17,
                                'example programs are missing')

    def test_every_example_assembles(self):
        for name in example_sources():
            with self.subTest(example=name):
                with open(os.path.join(EXAMPLES_DIR, name), 'r') as f:
                    result = assemble(f.read(), origin=LOADER_ORIGIN)
                self.assertEqual(
                    result.errors, [],
                    f'{name} failed to assemble: {result.errors}')
                self.assertTrue(result.success)
                self.assertGreater(len(result.bytecode), 0)

    def test_every_example_ends_with_halt(self):
        from core.isa_spec import MNEMONICS
        halt = MNEMONICS['HALT'].opcode
        for name in example_sources():
            with self.subTest(example=name):
                with open(os.path.join(EXAMPLES_DIR, name), 'r') as f:
                    result = assemble(f.read(), origin=LOADER_ORIGIN)
                self.assertIn(bytes([halt]), result.bytecode,
                              f'{name} contains no HALT instruction')


@unittest.skipUnless(os.path.exists(VM_BINARY),
                     'VM runtime binary not built')
class TestExamplesRun(unittest.TestCase):
    """Every example must run on the real VM and produce its documented
    output."""

    def _run(self, name):
        from core.assembler import build_vsp_container
        with open(os.path.join(EXAMPLES_DIR, name), 'r') as f:
            result = assemble(f.read(), origin=LOADER_ORIGIN)
        self.assertTrue(result.success, f'{name} failed to assemble')
        import tempfile
        with tempfile.NamedTemporaryFile(
                suffix='.vspbin', delete=False) as tmp:
            tmp.write(build_vsp_container(result.bytecode))
            tmp_path = tmp.name
        try:
            proc = subprocess.run(
                [VM_BINARY, tmp_path], capture_output=True, timeout=15)
        finally:
            os.unlink(tmp_path)
        return proc

    def test_examples_execute_with_expected_output(self):
        for name in example_sources():
            with self.subTest(example=name):
                proc = self._run(name)
                self.assertEqual(
                    proc.returncode, 0,
                    f'{name} exited with {proc.returncode}: '
                    f'{proc.stderr.decode(errors="replace")}')
                self.assertIn(b'VM halted', proc.stdout,
                              f'{name} did not halt cleanly')
                stdout = proc.stdout.decode(errors='replace')
                # fail paths in the examples print a lone 'N'
                self.assertIsNone(
                    re.search(r'(^|\n)N', stdout),
                    f'{name} reported a failed check')
                for marker in EXPECTED_OUTPUT.get(name, []):
                    self.assertIn(marker, stdout,
                                  f'{name} missing expected output '
                                  f'{marker!r}')


@unittest.skipUnless(os.path.exists(PACKER) and os.path.exists(PAYLOAD_18),
                     'self-decrypting packer not available')
class TestSelfDecryptingPacker(unittest.TestCase):
    """The packer ties the crypter's VM-native algorithm to the VM's DECODE
    opcode: host-side encrypted payloads must be exactly what the stub
    decrypts at runtime, and statically unreadable."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            'pack_selfdecrypt', PACKER)
        cls.packer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packer)
        with open(PAYLOAD_18, 'r') as f:
            cls.source = f.read()

    def test_pack_default_and_16bit_keys(self):
        for key in (self.packer.DEFAULT_KEY, 0xBEEF):
            with self.subTest(key=key):
                result = self.packer.pack(self.source, key=key)
                self.assertTrue(result.success, result.error)
                self.assertEqual(
                    result.payload_origin,
                    0x1000 + self.packer.stub_size(key))
                self.assertEqual(len(result.ciphertext),
                                 len(result.payload_bytecode))

    def test_ciphertext_roundtrips_through_crypter(self):
        """XOR_ROT is an involution: decrypting the embedded ciphertext
        with the same key must reproduce the payload bytecode exactly -
        this is the host<->VM byte-identity contract."""
        from core.crypter import VesperCrypter, EncryptionAlgorithm
        result = self.packer.pack(self.source)
        self.assertTrue(result.success, result.error)
        dec = VesperCrypter().crypt(
            result.ciphertext, result.key.to_bytes(4, 'little'),
            EncryptionAlgorithm.XOR_ROT)
        self.assertTrue(dec.success, dec.error)
        self.assertEqual(dec.data, result.payload_bytecode)

    def test_packed_binary_is_statically_clean(self):
        """No payload plaintext may appear in the packed container."""
        result = self.packer.pack(self.source)
        self.assertTrue(result.success, result.error)
        for marker in (b'SELF-DECRYPTING', b'launch', b'codes'):
            self.assertNotIn(marker, result.container)
        # but the ciphertext itself must be there
        self.assertIn(result.ciphertext, result.container)

    def test_payload_with_org_is_rejected(self):
        result = self.packer.pack("org 0x1000\nhalt\n")
        self.assertFalse(result.success)
        self.assertIn('org', result.error)

    @unittest.skipUnless(os.path.exists(VM_BINARY),
                         'VM runtime binary not built')
    def test_packed_binary_executes_on_vm(self):
        import tempfile
        for key in (self.packer.DEFAULT_KEY, 0xBEEF):
            with self.subTest(key=key):
                result = self.packer.pack(self.source, key=key)
                self.assertTrue(result.success, result.error)
                with tempfile.NamedTemporaryFile(
                        suffix='.vspbin', delete=False) as tmp:
                    tmp.write(result.container)
                    tmp_path = tmp.name
                try:
                    proc = subprocess.run(
                        [VM_BINARY, tmp_path],
                        capture_output=True, timeout=15)
                finally:
                    os.unlink(tmp_path)
                self.assertEqual(proc.returncode, 0)
                self.assertIn(b'SELF-DECRYPTING PAYLOAD', proc.stdout)


if __name__ == '__main__':
    unittest.main()
