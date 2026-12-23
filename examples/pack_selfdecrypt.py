#!/usr/bin/env python3
"""
Vesper ESP Self-Decrypting Binary Packer - CLI

Thin command-line wrapper around core.packer (vesper-gui/src/core/packer.py),
which is also used by the GUI Builder tab's "Self-Decrypting VSP" output
format. Packs a .vsp payload into a self-decrypting .vspbin:

    [ DECODE stub (cleartext) ][ payload bytecode, rotating-XOR encrypted ]

The stub rebuilds the 32-bit key in V1, runs the DECODE opcode (0x84) over
the ciphertext in place, then JMPs into the freshly decrypted bytecode.
The encryption is the crypter's VM-native mode, byte-identical to the VM's
DECODE/ENCODE opcodes - the host packs what only the VM can unpack.

Usage:
    python3 pack_selfdecrypt.py payload.vsp -o packed.vspbin
    python3 pack_selfdecrypt.py payload.vsp -o packed.vspbin \
        --key 0xDEADBEEF --listing --dump-stub stub.vsp
    ../vesper-esp/build/vesper-esp-modular packed.vspbin

Payload rules:
    - no 'org' directive (the packer picks the load address)
    - must assemble cleanly with the standard assembler dialect
"""

import argparse
import os
import sys

# examples/ -> repo root -> vesper-gui/src (works both as a script and
# when imported from the test suite)
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_REPO_ROOT, 'vesper-gui', 'src'))

# Re-exported so tests and scripts can use this module as the packer API
from core.packer import (  # noqa: E402,F401
    pack, stub_size, PackResult, DEFAULT_KEY,
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Pack a .vsp payload into a self-decrypting .vspbin "
                    "(DECODE stub + VM-native rotating-XOR ciphertext)")
    parser.add_argument("input", help="payload Vesper source (.vsp, no org)")
    parser.add_argument("-o", "--output", required=True,
                        help="output .vspbin (loadable by the VM runtime)")
    parser.add_argument("--key", default=f"{DEFAULT_KEY:#x}",
                        help="32-bit rotating-XOR key "
                             f"(default: {DEFAULT_KEY:#010x}, the crypter/"
                             f"g-socket default)")
    parser.add_argument("--listing", action="store_true",
                        help="print the packed binary's assembly listing")
    parser.add_argument("--dump-stub",
                        help="also write the generated stub source here")
    args = parser.parse_args(argv)

    try:
        key = int(args.key, 0)
    except ValueError:
        print(f"error: invalid key: {args.key}", file=sys.stderr)
        return 2
    if not 0 < key <= 0xFFFFFFFF:
        print("error: key must be a nonzero 32-bit value", file=sys.stderr)
        return 2

    try:
        with open(args.input, 'r') as f:
            source = f.read()
    except OSError as e:
        print(f"error: cannot read {args.input}: {e}", file=sys.stderr)
        return 2

    result = pack(source, key=key)
    if not result.success:
        print(f"error: {result.error}", file=sys.stderr)
        return 1

    try:
        with open(args.output, 'wb') as f:
            f.write(result.container)
    except OSError as e:
        print(f"error: cannot write {args.output}: {e}", file=sys.stderr)
        return 2

    print(f"payload:  {len(result.payload_bytecode)} bytes, "
          f"assembled for 0x{result.payload_origin:04X}")
    print(f"stub:     {result.stub_size} bytes "
          f"(key rebuilt in V1, DECODE 0x84, JMP)")
    print(f"key:      0x{result.key:08X} (VM-native rotating XOR)")
    print(f"packed:   {len(result.container)} bytes -> {args.output}")
    if args.dump_stub:
        with open(args.dump_stub, 'w') as f:
            f.write(result.stub_source)
        print(f"stub source -> {args.dump_stub}")
    if args.listing:
        print(result.listing)
    return 0


if __name__ == '__main__':
    sys.exit(main())
