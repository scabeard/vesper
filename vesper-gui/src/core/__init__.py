"""
Vesper ESP GUI Core Module
Contains core functionality for VM building, opcode definitions, and system integration
"""

# Import core classes and functions
from .vm_builder import VesperVMBuilder, BuildStatus
from .crypter import VesperCrypter, EncryptionAlgorithm, CryptoResult
from .binder import VesperBinder, BindMethod, BindResult
from .opcode_definitions import (
    OPCODE_DEFINITIONS, 
    ENCODING_FORMATS, 
    INSTRUCTION_CATEGORIES,
    get_opcode_info,
    get_encoding_description,
    get_category_opcodes
)
from .isa_spec import (
    INSTRUCTIONS,
    OPCODES,
    MNEMONICS,
    IMPLEMENTED_OPCODES,
    is_defined,
    is_implemented
)

__all__ = [
    'VesperVMBuilder',
    'BuildStatus',
    'VesperCrypter',
    'EncryptionAlgorithm',
    'CryptoResult',
    'VesperBinder',
    'BindMethod',
    'BindResult',
    'OPCODE_DEFINITIONS',
    'ENCODING_FORMATS',
    'INSTRUCTION_CATEGORIES',
    'get_opcode_info',
    'get_encoding_description',
    'get_category_opcodes',
    'INSTRUCTIONS',
    'OPCODES',
    'MNEMONICS',
    'IMPLEMENTED_OPCODES',
    'is_defined',
    'is_implemented'
]
