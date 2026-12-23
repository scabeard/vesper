"""
Vesper ESP VM Opcode Definitions

BACKWARD-COMPATIBILITY SHIM over core.isa_spec - the single source of truth
that mirrors vesper-esp/src/vm/modules/config/isa_config.asm (the real VM).

Previously this module carried a fictional 256-entry x86-flavored table whose
numbering did not match the VM at all (MOV=0x18, evasion at 0xE0+). Anything
built from that table was garbage to the real dispatcher. The real opcode
map now lives in isa_spec.py; this module keeps the original API so existing
consumers (builder tab, vm_builder, core package exports) keep working.
"""

from .isa_spec import (
    ENCODING_FORMATS,
    INSTRUCTION_CATEGORIES,
    INSTRUCTIONS,
    get_instruction,
    is_defined,
    is_implemented,
)


def _to_legacy_dict(spec) -> dict:
    """Project an InstructionSpec into the legacy definition shape"""
    return {
        "name": spec.mnemonic,
        "description": spec.description,
        "encoding": spec.encoding,
        "cycles": spec.cycles,
        # New fields (safe for old consumers, useful for new ones)
        "category": spec.category,
        "implemented": spec.implemented,
        "handler": spec.handler,
    }


# Same shape as before: {opcode: {"name", "description", "encoding", "cycles"}}
OPCODE_DEFINITIONS = {i.opcode: _to_legacy_dict(i) for i in INSTRUCTIONS}


def get_opcode_info(opcode):
    """Get information about a specific opcode"""
    if is_defined(opcode):
        return _to_legacy_dict(get_instruction(opcode))
    return {"name": f"UNKNOWN_{opcode:02X}",
            "description": "Unknown opcode", "encoding": "NONE",
            "cycles": 1, "category": "Unknown",
            "implemented": False, "handler": ""}


def get_encoding_description(encoding):
    """Get description of an encoding format"""
    return ENCODING_FORMATS.get(encoding, "Unknown encoding")


def get_category_opcodes(category):
    """Get all opcodes in a specific category"""
    return INSTRUCTION_CATEGORIES.get(category, [])
