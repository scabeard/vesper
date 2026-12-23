"""
Vesper ESP VM Builder Core
Handles VM compilation, bytecode generation, and build process management
"""

import os
import json
import tempfile
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from enum import Enum

from .opcode_definitions import OPCODE_DEFINITIONS, get_opcode_info
from .assembler import (
    assemble, build_vsp_container, listing_text, LOADER_ORIGIN,
)
from .packer import pack as pack_self_decrypting, DEFAULT_KEY as PACK_KEY

# Output formats that produce a file the real VM runtime can load
VSP_OUTPUT_FORMAT = "VSP Binary (VM-loadable)"
SELF_DECRYPTING_FORMAT = "Self-Decrypting VSP (VM-loadable)"


class BuildStatus(Enum):
    """Build status enumeration"""
    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"


@dataclass
class ValidationResult:
    """Result of source code validation"""
    valid: bool
    error: Optional[str] = None
    warnings: List[str] = None
    stats: Dict[str, Any] = None


@dataclass
class BytecodeResult:
    """Result of bytecode generation"""
    success: bool
    bytecode: Optional[bytes] = None
    error: Optional[str] = None
    metadata: Dict[str, Any] = None


@dataclass
class CompileResult:
    """Result of VM compilation"""
    success: bool
    output: Optional[str] = None
    error: Optional[str] = None
    artifacts: List[str] = None


class VesperVMBuilder:
    """Core VM builder for Vesper ESP"""
    
    def __init__(self):
        self.build_status = BuildStatus.PENDING
        self.current_build_options = None
        
    def validate_source(self, source_code: str) -> ValidationResult:
        """Validate Vesper assembly source by running the real assembler
        (parse-only: reports line-numbered errors and warnings)."""
        try:
            result = assemble(source_code)
            warnings = list(result.warnings)
            stats = dict(result.stats)
            stats['comments'] = sum(
                1 for line in source_code.splitlines() if ';' in line)

            if stats.get('sections', 0) == 0:
                warnings.append(
                    "No sections defined. Consider adding a .text section.")
            if stats.get('instructions', 0) == 0 and not result.errors:
                warnings.append(
                    "No instructions found. This will result in an empty VM.")

            if result.errors:
                return ValidationResult(
                    valid=False,
                    error="\n".join(result.errors),
                    warnings=warnings,
                    stats=stats,
                )
            return ValidationResult(valid=True, warnings=warnings, stats=stats)

        except Exception as e:
            return ValidationResult(
                valid=False,
                error=f"Validation error: {str(e)}"
            )
    
    def generate_bytecode(self, source_code: str, options: Dict[str, Any]) -> BytecodeResult:
        """Generate real VM bytecode from Vesper assembly source.

        Programs targeting the VM loader (VSP output) are assembled with
        origin 0x1000 (PROGRAM_LOAD_ADDR in vm_loader.asm) so absolute
        label addresses resolve correctly at runtime.
        """
        try:
            output_format = options.get('output_format', 'Raw Binary')

            if output_format == SELF_DECRYPTING_FORMAT:
                # DECODE stub + VM-native rotating-XOR ciphertext (core.packer)
                key = options.get('pack_key') or PACK_KEY
                packed = pack_self_decrypting(source_code, key=key)
                if not packed.success:
                    return BytecodeResult(
                        success=False,
                        error="Self-decrypting pack failed: " + packed.error
                    )
                return BytecodeResult(
                    success=True,
                    bytecode=packed.bytecode,
                    metadata={
                        'bytecode_size': len(packed.bytecode),
                        'instruction_count': 0,  # mixed stub + data
                        'data_bytes': len(packed.ciphertext),
                        'origin': LOADER_ORIGIN,
                        'labels': {},
                        'warnings': [],
                        'listing': packed.listing,
                        'pack_key': packed.key,
                        'payload_origin': packed.payload_origin,
                        'payload_size': len(packed.payload_bytecode),
                        'stub_size': packed.stub_size,
                    }
                )

            origin = (LOADER_ORIGIN if output_format == VSP_OUTPUT_FORMAT
                      else 0x0000)
            result = assemble(source_code, origin=origin)

            if not result.success:
                return BytecodeResult(
                    success=False,
                    error="Assembly failed:\n" + "\n".join(result.errors)
                )

            metadata = {
                'bytecode_size': len(result.bytecode),
                'instruction_count': result.stats.get('instructions', 0),
                'data_bytes': result.stats.get('data_bytes', 0),
                'origin': result.origin,
                'labels': result.labels,
                'warnings': result.warnings,
                'listing': listing_text(result),
            }

            return BytecodeResult(
                success=True,
                bytecode=result.bytecode,
                metadata=metadata
            )

        except Exception as e:
            return BytecodeResult(
                success=False,
                error=f"Bytecode generation failed: {str(e)}"
            )
    
    def compile_vm(self, bytecode: bytes, output_path: str, options: Dict[str, Any]) -> CompileResult:
        """Compile VM bytecode to executable"""
        try:
            # Determine output format
            output_format = options.get('output_format', 'Windows PE')

            if output_format in (VSP_OUTPUT_FORMAT, SELF_DECRYPTING_FORMAT):
                result = self._compile_vsp(bytecode, output_path, options)
            elif output_format == 'Windows PE':
                result = self._compile_pe(bytecode, output_path, options)
            elif output_format == 'Linux ELF':
                result = self._compile_elf(bytecode, output_path, options)
            else:  # Raw Binary
                result = self._compile_raw(bytecode, output_path, options)
            
            return result
            
        except Exception as e:
            return CompileResult(
                success=False,
                error=f"Compilation failed: {str(e)}"
            )
    
    def _compile_vsp(self, bytecode: bytes, output_path: str, options: Dict[str, Any]) -> CompileResult:
        """Write a VSP container the real VM runtime can load and execute
        (16-byte header checked by vm_check_vsp_signature in vm_loader.asm).

        Run with:  vesper-esp/build/vesper-esp-modular <output_path>
        """
        try:
            with open(output_path, 'wb') as f:
                f.write(build_vsp_container(bytecode))

            return CompileResult(
                success=True,
                output=output_path,
                artifacts=[output_path]
            )

        except Exception as e:
            return CompileResult(
                success=False,
                error=f"VSP container write failed: {str(e)}"
            )

    def _compile_pe(self, bytecode: bytes, output_path: str, options: Dict[str, Any]) -> CompileResult:
        """Compile to Windows PE format"""
        try:
            # Create PE header (simplified)
            pe_data = bytearray()
            
            # DOS header
            pe_data.extend(b'MZ')  # DOS signature
            pe_data.extend(b'\x00' * 58)  # Minimal DOS header
            
            # PE signature
            pe_data.extend(b'PE\x00\x00')
            
            # COFF header (simplified)
            pe_data.extend((0x8664).to_bytes(2, 'little'))  # Machine (x64)
            pe_data.extend((1).to_bytes(2, 'little'))  # Number of sections
            pe_data.extend(b'\x00' * 12)  # Timestamp, etc.
            
            # Optional header (simplified)
            pe_data.extend((0x20b).to_bytes(2, 'little'))  # Magic (PE32+)
            pe_data.extend(b'\x00' * 222)  # Optional header data
            
            # Section header
            pe_data.extend(b'.text\x00\x00\x00')  # Section name
            pe_data.extend(len(bytecode).to_bytes(4, 'little'))  # Virtual size
            pe_data.extend(len(bytecode).to_bytes(4, 'little'))  # Size of raw data
            pe_data.extend((0x1000).to_bytes(4, 'little'))  # Virtual address
            pe_data.extend((0x200).to_bytes(4, 'little'))  # Pointer to raw data
            pe_data.extend(b'\x00' * 24)  # Remaining section header
            
            # Pad to file alignment
            while len(pe_data) < 0x200:
                pe_data.append(0x00)
            
            # Add bytecode
            pe_data.extend(bytecode)
            
            # Write to file
            with open(output_path, 'wb') as f:
                f.write(pe_data)
            
            artifacts = [output_path]
            
            # Generate additional files if requested
            if options.get('debug_info', False):
                debug_path = output_path + '.dbg'
                with open(debug_path, 'w') as f:
                    f.write(f"Vesper VM Debug Information\n")
                    f.write(f"Bytecode Size: {len(bytecode)} bytes\n")
                    f.write(f"Output: {output_path}\n")
                artifacts.append(debug_path)
            
            return CompileResult(
                success=True,
                output=output_path,
                artifacts=artifacts
            )
            
        except Exception as e:
            return CompileResult(
                success=False,
                error=f"PE compilation failed: {str(e)}"
            )
    
    def _compile_elf(self, bytecode: bytes, output_path: str, options: Dict[str, Any]) -> CompileResult:
        """Compile to Linux ELF format"""
        try:
            # Create ELF header (simplified)
            elf_data = bytearray()
            
            # ELF header
            elf_data.extend(b'\x7fELF')  # Magic
            elf_data.append(2)  # 64-bit
            elf_data.append(1)  # Little endian
            elf_data.append(1)  # Version
            elf_data.extend(b'\x00' * 9)  # OS ABI, etc.
            elf_data.extend((2).to_bytes(2, 'little'))  # Type (executable)
            elf_data.extend((0x3e).to_bytes(2, 'little'))  # Machine (x86-64)
            elf_data.extend((1).to_bytes(4, 'little'))  # Version
            elf_data.extend(b'\x00' * 32)  # Entry point, etc.
            elf_data.extend((64).to_bytes(4, 'little'))  # Program header offset
            elf_data.extend(b'\x00' * 28)  # Section header info
            
            # Program header
            elf_data.extend((1).to_bytes(4, 'little'))  # Type (load)
            elf_data.extend((5).to_bytes(4, 'little'))  # Flags (read + execute)
            elf_data.extend((0).to_bytes(8, 'little'))  # Offset
            elf_data.extend((0x400000).to_bytes(8, 'little'))  # Virtual address
            elf_data.extend((0x400000).to_bytes(8, 'little'))  # Physical address
            elf_data.extend(len(elf_data).to_bytes(8, 'little'))  # File size
            elf_data.extend(len(elf_data).to_bytes(8, 'little'))  # Memory size
            elf_data.extend((0x1000).to_bytes(8, 'little'))  # Alignment
            
            # Add bytecode
            elf_data.extend(bytecode)
            
            # Write to file
            with open(output_path, 'wb') as f:
                f.write(elf_data)
            
            artifacts = [output_path]
            
            return CompileResult(
                success=True,
                output=output_path,
                artifacts=artifacts
            )
            
        except Exception as e:
            return CompileResult(
                success=False,
                error=f"ELF compilation failed: {str(e)}"
            )
    
    def _compile_raw(self, bytecode: bytes, output_path: str, options: Dict[str, Any]) -> CompileResult:
        """Compile to raw binary format"""
        try:
            with open(output_path, 'wb') as f:
                f.write(bytecode)
            
            artifacts = [output_path]
            
            return CompileResult(
                success=True,
                output=output_path,
                artifacts=artifacts
            )
            
        except Exception as e:
            return CompileResult(
                success=False,
                error=f"Raw binary compilation failed: {str(e)}"
            )
    
    def generate_output_files(self, compile_result: CompileResult, output_path: str, options: Dict[str, Any]):
        """Generate additional output files (symbols, maps, etc.)"""
        try:
            # Generate symbol map
            if options.get('debug_info', False):
                map_path = output_path + '.map'
                with open(map_path, 'w') as f:
                    f.write("Vesper VM Symbol Map\n")
                    f.write("=" * 40 + "\n")
                    f.write(f"Output: {output_path}\n")
                    if options.get('listing'):
                        f.write("\nAssembly listing (address: bytes  source):\n")
                        f.write(options['listing'] + "\n")
                    if options.get('labels'):
                        f.write("\nSymbols:\n")
                        for name, addr in sorted(
                                options['labels'].items(),
                                key=lambda kv: kv[1]):
                            f.write(f"  {name}: 0x{addr:04X}\n")
            
            # Generate configuration file
            config_path = output_path + '.cfg'
            config = {
                'vesper_version': '1.0',
                'output_format': options.get('output_format', 'Windows PE'),
                'optimization': options.get('optimization', 'None'),
                'features': {
                    'crypto': options.get('enable_crypto', False),
                    'obfuscation': options.get('enable_obfuscation', False),
                    'antidebug': options.get('enable_antidebug', False)
                },
                'modules': options.get('selected_modules', [])
            }
            
            with open(config_path, 'w') as f:
                json.dump(config, f, indent=2)
            
            if compile_result.artifacts:
                compile_result.artifacts.extend([map_path, config_path])
            else:
                compile_result.artifacts = [map_path, config_path]
                
        except Exception as e:
            # Log error but don't fail the build
            print(f"Warning: Failed to generate output files: {str(e)}")
    
    def get_build_status(self) -> BuildStatus:
        """Get current build status"""
        return self.build_status
    
    def set_build_status(self, status: BuildStatus):
        """Set build status"""
        self.build_status = status
