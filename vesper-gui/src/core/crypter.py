"""
Vesper ESP Crypter Core
Handles payload encryption, obfuscation, and polymorphic mutation
Mirrors the encryption features of the VM's g-socket and evasion modules
"""

import os
import hashlib
import secrets
from typing import Dict, Any, Optional
from dataclasses import dataclass
from enum import Enum


class EncryptionAlgorithm(Enum):
    """Supported encryption algorithms (aligned with GSOCK_ENC_* constants)"""
    XOR_ROT = "xor_rot"        # Custom rotating XOR (vm_gsocket_encrypt_data)
    AES_256 = "aes_256"        # AES-256-CBC
    RC4 = "rc4"                # RC4 stream cipher
    STEGANO_XOR = "stegano"    # XOR with steganographic key schedule


@dataclass
class CryptoResult:
    """Result of an encryption/decryption operation"""
    success: bool
    data: Optional[bytes] = None
    error: Optional[str] = None
    metadata: Dict[str, Any] = None


class VesperCrypter:
    """Core crypter for Vesper ESP payloads"""

    DEFAULT_KEY = 0xDEADBEEF  # Matches the VM's default g-socket key
    POLY_MAGIC = b'VSPOLY'    # Cleartext polymorphic-header marker

    def __init__(self):
        self.last_operation: Optional[CryptoResult] = None

    # ------------------------------------------------------------------
    # Key management
    # ------------------------------------------------------------------
    def generate_key(self, algorithm: EncryptionAlgorithm) -> bytes:
        """Generate a cryptographically secure random key for the algorithm"""
        if algorithm == EncryptionAlgorithm.AES_256:
            return secrets.token_bytes(32)  # 256-bit key
        if algorithm == EncryptionAlgorithm.RC4:
            return secrets.token_bytes(16)  # 128-bit key
        # XOR-based schemes use a 32-bit key presented as 4 bytes
        return secrets.token_bytes(4)

    # ------------------------------------------------------------------
    # Algorithm implementations
    # ------------------------------------------------------------------
    def _xor_rot(self, data: bytes, key: bytes) -> bytes:
        """Rotating XOR - byte-identical to vm_gsocket_encrypt_data:
        XOR each byte with the key's low byte, then ROR the key by 1."""
        key32 = int.from_bytes(key[:4].ljust(4, b'\x00'), 'little')
        out = bytearray(len(data))
        for i, b in enumerate(data):
            out[i] = b ^ (key32 & 0xFF)
            key32 = ((key32 >> 1) | (key32 << 31)) & 0xFFFFFFFF
        return bytes(out)

    def _stegano_xor(self, data: bytes, key: bytes) -> bytes:
        """XOR with a position-dependent key derived from a seed, used to
        blend payload bytes into a carrier without a constant key pattern."""
        seed = hashlib.sha256(key).digest()
        out = bytearray(len(data))
        counter = 0
        for i, b in enumerate(data):
            if i % 32 == 0:
                seed = hashlib.sha256(seed + counter.to_bytes(4, 'little')).digest()
                counter += 1
            out[i] = b ^ seed[i % 32]
        return bytes(out)

    def _rc4(self, data: bytes, key: bytes) -> bytes:
        """RC4 stream cipher (KSA + PRGA)"""
        s = list(range(256))
        j = 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) & 0xFF
            s[i], s[j] = s[j], s[i]
        out = bytearray()
        i = j = 0
        for byte in data:
            i = (i + 1) & 0xFF
            j = (j + s[i]) & 0xFF
            s[i], s[j] = s[j], s[i]
            out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
        return bytes(out)

    def _aes_256(self, data: bytes, key: bytes, decrypt: bool = False) -> bytes:
        """AES-256-CBC via the cryptography package (IV prepended to output)"""
        try:
            from cryptography.hazmat.primitives.ciphers import (
                Cipher, algorithms, modes
            )
            from cryptography.hazmat.primitives import padding
        except ImportError:
            raise RuntimeError(
                "AES-256 requires the 'cryptography' package "
                "(pip install cryptography)"
            )
        if decrypt:
            iv, ct = data[:16], data[16:]
            cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
            dec = cipher.decryptor()
            padded = dec.update(ct) + dec.finalize()
            unpadder = padding.PKCS7(128).unpadder()
            return unpadder.update(padded) + unpadder.finalize()
        iv = secrets.token_bytes(16)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(data) + padder.finalize()
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        enc = cipher.encryptor()
        return iv + enc.update(padded) + enc.finalize()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def crypt(self, data: bytes, key: bytes,
              algorithm: EncryptionAlgorithm, decrypt: bool = False,
              polymorphic: bool = False) -> CryptoResult:
        """Encrypt or decrypt data with the selected algorithm"""
        try:
            if not data:
                return CryptoResult(success=False, error="No input data")
            if not key:
                return CryptoResult(success=False, error="No key provided")

            if decrypt and data.startswith(self.POLY_MAGIC):
                # Strip a cleartext polymorphic header before decrypting
                # so polymorphic encrypts round-trip correctly.
                junk_len = data[len(self.POLY_MAGIC)]
                data = data[len(self.POLY_MAGIC) + 1 + junk_len:]

            if algorithm == EncryptionAlgorithm.XOR_ROT:
                out = self._xor_rot(data, key)
            elif algorithm == EncryptionAlgorithm.STEGANO_XOR:
                out = self._stegano_xor(data, key)
            elif algorithm == EncryptionAlgorithm.RC4:
                out = self._rc4(data, key)
            elif algorithm == EncryptionAlgorithm.AES_256:
                out = self._aes_256(data, key, decrypt=decrypt)
            else:
                return CryptoResult(
                    success=False, error=f"Unknown algorithm: {algorithm}")

            if polymorphic and not decrypt:
                # Header goes on AFTER encryption (like a packer stub), so
                # the junk randomizes the file and the VSPOLY marker is a
                # detectable artifact for the blue team's artifact hunter.
                out = self._insert_polymorphic_header(out)

            metadata = {
                'algorithm': algorithm.value,
                'mode': 'decrypt' if decrypt else 'encrypt',
                'input_size': len(data),
                'output_size': len(out),
                'key_sha256': hashlib.sha256(key).hexdigest()[:16],
                'polymorphic': polymorphic and not decrypt,
            }
            result = CryptoResult(success=True, data=out, metadata=metadata)
            self.last_operation = result
            return result
        except Exception as e:
            return CryptoResult(success=False, error=str(e))

    def _insert_polymorphic_header(self, data: bytes) -> bytes:
        """Insert a variable-length junk header (mirrors the VM's JUNK
        opcode 0x85) so identical payloads encrypt to different outputs."""
        junk_len = secrets.randbelow(48) + 16
        junk = secrets.token_bytes(junk_len)
        # VSPOLY magic + junk length + junk + data
        return self.POLY_MAGIC + bytes([junk_len]) + junk + data

    def crypt_file(self, input_path: str, output_path: str, key: bytes,
                   algorithm: EncryptionAlgorithm, decrypt: bool = False,
                   polymorphic: bool = False) -> CryptoResult:
        """Encrypt or decrypt a file on disk"""
        try:
            with open(input_path, 'rb') as f:
                data = f.read()
        except OSError as e:
            return CryptoResult(success=False, error=f"Cannot read input: {e}")

        result = self.crypt(data, key, algorithm,
                            decrypt=decrypt, polymorphic=polymorphic)
        if not result.success:
            return result
        try:
            with open(output_path, 'wb') as f:
                f.write(result.data)
        except OSError as e:
            return CryptoResult(success=False, error=f"Cannot write output: {e}")
        result.metadata['input_path'] = input_path
        result.metadata['output_path'] = output_path
        return result
