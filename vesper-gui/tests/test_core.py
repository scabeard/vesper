"""
Unit tests for Vesper ESP GUI core modules (crypter + binder + packer,
and the VM builder's self-decrypting output format)
Run with: python3 -m unittest discover -s tests -v
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from core.crypter import VesperCrypter, EncryptionAlgorithm
from core.binder import VesperBinder, BindMethod

# vesper-gui/tests -> repo root
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))


class TestCrypter(unittest.TestCase):
    """Encryption round-trip tests for all supported algorithms"""

    PAYLOAD = b'Vesper ESP test payload \x00\x01\x02\xfe\xff' * 16

    def setUp(self):
        self.crypter = VesperCrypter()

    def test_roundtrip_all_algorithms(self):
        for alg in EncryptionAlgorithm:
            with self.subTest(algorithm=alg.value):
                key = self.crypter.generate_key(alg)
                enc = self.crypter.crypt(self.PAYLOAD, key, alg)
                self.assertTrue(enc.success, enc.error)
                self.assertNotEqual(enc.data, self.PAYLOAD)
                dec = self.crypter.crypt(enc.data, key, alg, decrypt=True)
                self.assertTrue(dec.success, dec.error)
                self.assertEqual(dec.data, self.PAYLOAD)

    def test_xor_rot_matches_vm_spec(self):
        # vm_gsocket_encrypt_data: XOR with key low byte, ROR key by 1
        key = (0xDEADBEEF).to_bytes(4, 'little')
        result = self.crypter.crypt(b'\x00\x00', key,
                                    EncryptionAlgorithm.XOR_ROT)
        self.assertTrue(result.success)
        # Byte 0: 0x00 ^ 0xEF = 0xEF
        self.assertEqual(result.data[0], 0xEF)
        # After ROR 0xDEADBEEF by 1 -> 0xEF56DF77, low byte = 0x77
        self.assertEqual(result.data[1], 0x77)

    def test_key_generation_sizes(self):
        self.assertEqual(
            len(self.crypter.generate_key(EncryptionAlgorithm.AES_256)), 32)
        self.assertEqual(
            len(self.crypter.generate_key(EncryptionAlgorithm.XOR_ROT)), 4)

    def test_polymorphic_header_varies(self):
        key = self.crypter.generate_key(EncryptionAlgorithm.XOR_ROT)
        a = self.crypter.crypt(self.PAYLOAD, key,
                               EncryptionAlgorithm.XOR_ROT, polymorphic=True)
        b = self.crypter.crypt(self.PAYLOAD, key,
                               EncryptionAlgorithm.XOR_ROT, polymorphic=True)
        self.assertTrue(a.success and b.success)
        self.assertNotEqual(a.data, b.data)  # junk header randomizes output

    def test_empty_input_rejected(self):
        result = self.crypter.crypt(b'', b'key', EncryptionAlgorithm.XOR_ROT)
        self.assertFalse(result.success)

    def test_file_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, 'plain.bin')
            enc = os.path.join(tmp, 'enc.bin')
            dec = os.path.join(tmp, 'dec.bin')
            with open(src, 'wb') as f:
                f.write(self.PAYLOAD)
            key = self.crypter.generate_key(EncryptionAlgorithm.AES_256)
            r1 = self.crypter.crypt_file(src, enc, key,
                                         EncryptionAlgorithm.AES_256)
            r2 = self.crypter.crypt_file(enc, dec, key,
                                         EncryptionAlgorithm.AES_256,
                                         decrypt=True)
            self.assertTrue(r1.success and r2.success)
            with open(dec, 'rb') as f:
                self.assertEqual(f.read(), self.PAYLOAD)


class TestBinder(unittest.TestCase):
    """Bind and inspect tests"""

    def setUp(self):
        self.binder = VesperBinder()
        self.tmp = tempfile.TemporaryDirectory()
        self.carrier = os.path.join(self.tmp.name, 'carrier.bin')
        self.payload = os.path.join(self.tmp.name, 'payload.bin')
        with open(self.carrier, 'wb') as f:
            f.write(b'CARRIER' * 200)
        with open(self.payload, 'wb') as f:
            f.write(b'PAYLOAD' * 20)

    def tearDown(self):
        self.tmp.cleanup()

    def test_bind_all_methods(self):
        for method in BindMethod:
            with self.subTest(method=method.value):
                out = os.path.join(self.tmp.name, f'bound_{method.value}.bin')
                result = self.binder.bind(self.carrier, self.payload, out,
                                          method)
                self.assertTrue(result.success, result.error)
                info = self.binder.inspect(out)
                self.assertTrue(info['bound'])
                self.assertEqual(info['method'], method.value)
                self.assertTrue(info['payload_sha256_ok'])

    def test_inspect_rejects_plain_file(self):
        info = self.binder.inspect(self.carrier)
        self.assertFalse(info['bound'])

    def test_bind_rejects_empty_payload(self):
        empty = os.path.join(self.tmp.name, 'empty.bin')
        open(empty, 'wb').close()
        out = os.path.join(self.tmp.name, 'out.bin')
        result = self.binder.bind(self.carrier, empty, out, BindMethod.APPEND)
        self.assertFalse(result.success)


class TestPackerCore(unittest.TestCase):
    """core.packer: DECODE stub + VM-native rotating-XOR ciphertext"""

    def setUp(self):
        from core import packer
        self.packer = packer

    def test_stub_sizes_match_encodings(self):
        self.assertEqual(self.packer.stub_size(self.packer.DEFAULT_KEY), 25)
        self.assertEqual(self.packer.stub_size(0xBEEF), 15)

    def test_pack_minimal_payload(self):
        result = self.packer.pack("halt\n")
        self.assertTrue(result.success, result.error)
        self.assertEqual(result.payload_origin,
                         0x1000 + self.packer.stub_size(result.key))
        self.assertEqual(len(result.ciphertext),
                         len(result.payload_bytecode))
        # container = 16-byte VSP header + raw bytecode
        self.assertEqual(len(result.container), 16 + len(result.bytecode))
        self.assertTrue(result.container.startswith(b'VESP'))

    def test_org_directive_rejected(self):
        result = self.packer.pack("org 0x1000\nhalt\n")
        self.assertFalse(result.success)
        self.assertIn('org', result.error)

    def test_packed_binary_is_statically_clean(self):
        src = ('mov v0, 2\nmov v1, msg\nmov v2, 7\nsyscall\nhalt\n'
               'msg db "TOPSECRET", 10\n')
        result = self.packer.pack(src)
        self.assertTrue(result.success, result.error)
        self.assertNotIn(b'TOPSECRET', result.container)
        self.assertIn(result.ciphertext, result.container)


class TestVMBuilderSelfDecrypt(unittest.TestCase):
    """The Builder's 'Self-Decrypting VSP (VM-loadable)' output format"""

    SOURCE = ('mov v0, 2\nmov v1, msg\nmov v2, 10\nsyscall\nhalt\n'
              'msg db "TOPSECRET", 10\n')

    def _build(self, tmp_path, key=None):
        from core.vm_builder import VesperVMBuilder, SELF_DECRYPTING_FORMAT
        builder = VesperVMBuilder()
        options = {'output_format': SELF_DECRYPTING_FORMAT,
                   'pack_key': key}
        bc = builder.generate_bytecode(self.SOURCE, options)
        self.assertTrue(bc.success, bc.error)
        self.assertIn('pack_key', bc.metadata)
        cr = builder.compile_vm(bc.bytecode, tmp_path, options)
        self.assertTrue(cr.success, cr.error)
        with open(tmp_path, 'rb') as f:
            return f.read()

    def test_container_wellformed_and_clean(self):
        import tempfile
        with tempfile.NamedTemporaryFile(
                suffix='.vspbin', delete=False) as tmp:
            tmp_path = tmp.name
        try:
            data = self._build(tmp_path)
        finally:
            os.unlink(tmp_path)
        self.assertTrue(data.startswith(b'VESP'))
        self.assertNotIn(b'TOPSECRET', data)
        # stub prologue: mov v0, <len> (R_IMM16)
        self.assertEqual(data[16], 0x01)
        self.assertEqual(data[17], 0x00)

    def test_org_payload_rejected_through_builder(self):
        from core.vm_builder import VesperVMBuilder, SELF_DECRYPTING_FORMAT
        builder = VesperVMBuilder()
        bc = builder.generate_bytecode(
            "org 0x1000\nhalt\n",
            {'output_format': SELF_DECRYPTING_FORMAT})
        self.assertFalse(bc.success)
        self.assertIn('org', bc.error)

    def test_packed_output_runs_on_vm(self):
        import subprocess
        vm = os.path.join(REPO_ROOT, 'vesper-esp', 'build',
                          'vesper-esp-modular')
        if not os.path.exists(vm):
            self.skipTest('VM runtime binary not built')
        with tempfile.NamedTemporaryFile(
                suffix='.vspbin', delete=False) as tmp:
            tmp_path = tmp.name
        try:
            self._build(tmp_path, key=0xBEEF)
            proc = subprocess.run([vm, tmp_path], capture_output=True,
                                  timeout=15)
        finally:
            os.unlink(tmp_path)
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b'TOPSECRET', proc.stdout)


if __name__ == '__main__':
    unittest.main()
