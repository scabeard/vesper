"""
Vesper ESP Binder Core
Handles binding VM payloads into carrier files
Mirrors the binder methods from the implementation plan
"""

import os
import struct
import hashlib
from typing import Dict, Any, Optional, List
from dataclasses import dataclass
from enum import Enum

from .crypter import VesperCrypter, EncryptionAlgorithm


class BindMethod(Enum):
    """Supported binding methods"""
    APPEND = "append"          # Payload appended with a VSPBIND trailer
    XOR_WRAPPED = "xor"        # Payload encrypted (rotating XOR) then appended
    STEGANO = "stegano"        # Payload encrypted with steganographic schedule


BIND_MAGIC = b'VSPBIND1'       # Binder trailer magic
TRAILER_STRUCT = '<8sB3xQQ32s'  # magic, method, payload_off, payload_size, sha256
TRAILER_SIZE = struct.calcsize(TRAILER_STRUCT)


@dataclass
class BindResult:
    """Result of a bind operation"""
    success: bool
    output_path: Optional[str] = None
    error: Optional[str] = None
    metadata: Dict[str, Any] = None


class VesperBinder:
    """Core binder for Vesper ESP payloads"""

    def __init__(self):
        self.crypter = VesperCrypter()

    def bind(self, carrier_path: str, payload_path: str, output_path: str,
             method: BindMethod, key: Optional[bytes] = None) -> BindResult:
        """Bind a payload into a carrier file"""
        try:
            with open(carrier_path, 'rb') as f:
                carrier = f.read()
            with open(payload_path, 'rb') as f:
                payload = f.read()
        except OSError as e:
            return BindResult(success=False, error=f"Cannot read input: {e}")

        if not carrier:
            return BindResult(success=False, error="Carrier file is empty")
        if not payload:
            return BindResult(success=False, error="Payload file is empty")

        try:
            if method == BindMethod.APPEND:
                bound = self._bind_append(carrier, payload)
            elif method == BindMethod.XOR_WRAPPED:
                bound = self._bind_xor(carrier, payload, key)
            elif method == BindMethod.STEGANO:
                bound = self._bind_stegano(carrier, payload, key)
            else:
                return BindResult(
                    success=False, error=f"Unknown method: {method}")
        except Exception as e:
            return BindResult(success=False, error=str(e))

        try:
            with open(output_path, 'wb') as f:
                f.write(bound)
            os.chmod(output_path, 0o755)
        except OSError as e:
            return BindResult(success=False, error=f"Cannot write output: {e}")

        return BindResult(success=True, output_path=output_path, metadata={
            'method': method.value,
            'carrier_size': len(carrier),
            'payload_size': len(payload),
            'output_size': len(bound),
            'payload_sha256': hashlib.sha256(payload).hexdigest()[:16],
        })

    # ------------------------------------------------------------------
    # Binding methods
    # ------------------------------------------------------------------
    def _make_trailer(self, method: BindMethod, offset: int,
                      payload: bytes) -> bytes:
        return struct.pack(
            TRAILER_STRUCT, BIND_MAGIC, list(BindMethod).index(method),
            offset, len(payload), hashlib.sha256(payload).digest())

    def _bind_append(self, carrier: bytes, payload: bytes) -> bytes:
        """Append payload after the carrier with a metadata trailer"""
        offset = len(carrier)
        return carrier + payload + self._make_trailer(
            BindMethod.APPEND, offset, payload)

    def _bind_xor(self, carrier: bytes, payload: bytes,
                  key: Optional[bytes]) -> bytes:
        """Encrypt the payload with rotating XOR before appending"""
        if not key:
            key = self.crypter.DEFAULT_KEY.to_bytes(4, 'big')
        result = self.crypter.crypt(payload, key, EncryptionAlgorithm.XOR_ROT)
        if not result.success:
            raise RuntimeError(result.error)
        offset = len(carrier)
        return carrier + result.data + self._make_trailer(
            BindMethod.XOR_WRAPPED, offset, result.data)

    def _bind_stegano(self, carrier: bytes, payload: bytes,
                      key: Optional[bytes]) -> bytes:
        """Encrypt with the steganographic key schedule before appending.
        (True slack-space interleaving applies to image/audio carriers;
        for binary carriers the payload is appended.)"""
        if not key:
            key = self.crypter.DEFAULT_KEY.to_bytes(4, 'big')
        encrypted = self.crypter.crypt(
            payload, key, EncryptionAlgorithm.STEGANO_XOR)
        if not encrypted.success:
            raise RuntimeError(encrypted.error)
        offset = len(carrier)
        return carrier + encrypted.data + self._make_trailer(
            BindMethod.STEGANO, offset, encrypted.data)

    # ------------------------------------------------------------------
    # Inspection (used by tests and the demo)
    # ------------------------------------------------------------------
    def inspect(self, bound_path: str) -> Dict[str, Any]:
        """Read binder metadata from a bound file"""
        with open(bound_path, 'rb') as f:
            data = f.read()
        if len(data) < TRAILER_SIZE:
            return {'bound': False, 'error': 'File too small for a trailer'}
        trailer = data[-TRAILER_SIZE:]
        magic, method_idx, offset, size, digest = struct.unpack(
            TRAILER_STRUCT, trailer)
        if magic != BIND_MAGIC:
            return {'bound': False, 'error': 'No VSPBIND trailer found'}
        payload = data[offset:offset + size]
        return {
            'bound': True,
            'method': list(BindMethod)[method_idx].value,
            'payload_offset': offset,
            'payload_size': size,
            'payload_sha256_ok': hashlib.sha256(payload).digest() == digest,
        }
