"""
Vesper ESP Assembler - two-pass .vsp source -> VM bytecode.

This is the real assembler behind the GUI Builder tab. It is driven entirely
by core.isa_spec (the single source of truth that mirrors isa_config.asm and
is enforced by tests/test_isa_spec.py), so the assembler can never drift from
the NASM VM.

Byte encodings match the VM's actual opcode handlers (op_mov.asm /
op_arith.asm), verified against the embedded demo program in
dispatcher_main.asm:

    MOV V0, 0x42   ->  01 00 42 00      (R_IMM16: [op] [reg] [imm16-le])
    MOV V2, V3     ->  02 03 02         (R_R:     [op] [src] [dst])
    ADD V0, 0x08   ->  05 00 08         (R_IMM8:  [op] [reg] [imm8])
    LOAD V1,[0x2000]-> 03 01 00 20      (R_ADDR16:[op] [reg] [addr16-le])
    HALT           ->  FF               (NONE:    [op])

Assembly dialect (a strict, documented subset of VESPER_LANGUAGE_SPECIFICATION.md
that matches what the VM actually executes):

    ; comment
    section .text | section .data      informational
    org 0x1000                         set absolute base address (before any code)
    name equ 0x42                      constant
    label:                             code/data label (forward refs allowed)
    msg db "Hi", 0                     byte data (strings, numbers, N dup(x))
    port dw 4444                       word data (little-endian)
    mov v0, 66  /  mov v0, #66         immediate (# optional)
    mov v0, v1                         register-to-register
    load v0, [msg]                     memory operand in brackets
    store [msg], v0  /  store v0, [msg]  either operand order
    jmp start                          bare label/address for ADDR16 ops

Registers V0-V7 are canonical; R0-R7 are accepted as aliases (the language
spec uses R-names). Everything is case-insensitive.
"""

import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

if __package__ in (None, ""):
    # Allow running as a script: python3 src/core/assembler.py ...
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from core.isa_spec import MNEMONICS, InstructionSpec  # noqa: E402
else:
    from .isa_spec import MNEMONICS, InstructionSpec

# --- Constants (mirror vm_loader.asm / vm_config.asm) ------------------------

DEFAULT_ORIGIN = 0x0000          # where the embedded demo runs (SEG_CODE_START)
LOADER_ORIGIN = 0x1000           # PROGRAM_LOAD_ADDR in vm_loader.asm
MAX_PROGRAM_SIZE = 61440         # MAX_PROGRAM_SIZE in vm_loader.asm

VSP_MAGIC = b"VESP"              # checked by vm_check_vsp_signature
VSP_VERSION = 1                  # loader requires version >= 1
VSP_HEADER_SIZE = 16             # magic(4) + version(4) + size(8)

# Instruction sizes in bytes, per encoding format (see ENCODING_FORMATS)
ENCODING_SIZES = {
    "NONE": 1,
    "R": 2,
    "IMM8": 2,
    "R_IMM8": 3,
    "R_IMM16": 4,
    "R_R": 3,
    "R_ADDR16": 4,
    "ADDR16": 3,
}

_REGISTER_RE = re.compile(r"^[VR]([0-7])$", re.IGNORECASE)
_LABEL_RE = re.compile(r"^([A-Za-z_]\w*)\s*:")
_EQU_RE = re.compile(r"^([A-Za-z_]\w*)\s+equ\s+(.+)$", re.IGNORECASE)
_DUP_RE = re.compile(r"^(\d+)\s+dup\s*\((.+)\)$", re.IGNORECASE)
_SYMBOL_RE = re.compile(r"^[A-Za-z_]\w*$")


class AssemblerError(Exception):
    """Single assembly error, tied to a source line."""
    def __init__(self, line_no: int, message: str):
        self.line_no = line_no
        self.message = message
        super().__init__(f"line {line_no}: {message}")


@dataclass
class ListingLine:
    """One row of the assembly listing (address -> bytes -> source)."""
    address: int
    data: bytes
    source: str

    def format(self) -> str:
        hex_bytes = " ".join(f"{b:02X}" for b in self.data)
        return f"{self.address:04X}: {hex_bytes:<14} {self.source}"



@dataclass
class AssemblyResult:
    """Result of assembling a Vesper source file."""
    success: bool
    bytecode: bytes = b""
    origin: int = DEFAULT_ORIGIN
    labels: Dict[str, int] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    listing: List[ListingLine] = field(default_factory=list)
    stats: Dict[str, int] = field(default_factory=dict)


# --- Mnemonic tables -----------------------------------------------------------

def _build_base_table() -> Dict[str, List[InstructionSpec]]:
    """Group specs by base mnemonic: MOV -> [MOV_IMM, MOV_REG], etc."""
    table: Dict[str, List[InstructionSpec]] = {}
    for spec in MNEMONICS.values():
        base = spec.mnemonic
        for suffix in ("_IMM", "_REG"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
                break
        table.setdefault(base, []).append(spec)
    return table


_BASE_TABLE = _build_base_table()


def _parse_register(token: str) -> Optional[int]:
    m = _REGISTER_RE.match(token.strip())
    return int(m.group(1)) if m else None


# --- Operand model ---------------------------------------------------------------

@dataclass
class _Operand:
    kind: str            # "reg" | "imm" | "mem"
    reg: int = -1        # kind == "reg"
    value: int = 0       # kind == "imm"/"mem" and resolved
    symbol: str = ""     # kind == "imm"/"mem" and unresolved (label/equ name)


def _parse_number(text: str) -> Optional[int]:
    """Parse a numeric literal (decimal, 0x hex, 0b binary, char)."""
    text = text.strip()
    if not text:
        return None
    if len(text) >= 3 and text.startswith("'") and text.endswith("'"):
        return ord(text[1])
    try:
        return int(text, 0)
    except ValueError:
        pass
    try:  # int(x, 0) rejects plain decimals with leading zeros like "007"
        return int(text, 10)
    except ValueError:
        return None


def _parse_operand(token: str, line_no: int) -> _Operand:
    token = token.strip()
    if not token:
        raise AssemblerError(line_no, "empty operand")
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        if _parse_register(inner) is not None:
            raise AssemblerError(
                line_no, "register-indirect addressing is not supported "
                "by the VM encodings; use a direct address like [0x1000]")
        num = _parse_number(inner)
        if num is not None:
            return _Operand("mem", value=num)
        if _SYMBOL_RE.match(inner):
            return _Operand("mem", symbol=inner)
        raise AssemblerError(line_no, f"invalid memory operand: {token}")
    reg = _parse_register(token)
    if reg is not None:
        return _Operand("reg", reg=reg)
    imm_text = token[1:] if token.startswith("#") else token
    num = _parse_number(imm_text)
    if num is not None:
        return _Operand("imm", value=num)
    if _SYMBOL_RE.match(imm_text):
        return _Operand("imm", symbol=imm_text)
    raise AssemblerError(line_no, f"invalid operand: {token}")


# --- Statement model -------------------------------------------------------------

@dataclass
class _Statement:
    kind: str            # "instr" | "data" | "org" | "section"
    line_no: int
    raw: str
    spec: Optional[InstructionSpec] = None     # kind == "instr"
    operands: List[_Operand] = field(default_factory=list)
    data_unit: int = 1                          # kind == "data": 1=db 2=dw
    data_items: List[Tuple[str, object]] = field(default_factory=list)
    org_value: int = 0                          # kind == "org"


def _strip_comment(line: str) -> str:
    """Remove a ';' comment, respecting quoted strings/chars."""
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == ";":
            return line[:i]
    return line


def _split_operands(text: str, line_no: int) -> List[str]:
    """Split an operand list on commas that are not inside brackets/quotes."""
    parts, depth, quote, current = [], 0, None, []
    for ch in text:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            current.append(ch)
        elif ch == "[":
            depth += 1
            current.append(ch)
        elif ch == "]":
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return [p for p in (p.strip() for p in parts) if p]


def _select_spec(mnemonic: str, operands: List[_Operand],
                 line_no: int) -> InstructionSpec:
    """Resolve a (possibly base) mnemonic + operands to one ISA spec."""
    upper = mnemonic.upper()
    candidates = list(_BASE_TABLE.get(upper, []))
    # Allow fully-qualified mnemonics too (MOV_IMM, ADD_REG, ...)
    if upper in MNEMONICS and MNEMONICS[upper] not in candidates:
        candidates.append(MNEMONICS[upper])
    if not candidates:
        raise AssemblerError(line_no, f"unknown mnemonic: {mnemonic}")

    def shape_ok(spec: InstructionSpec) -> bool:
        kinds = [o.kind for o in operands]
        enc = spec.encoding
        if enc == "NONE":
            return len(operands) == 0
        if enc == "R":
            return kinds == ["reg"]
        if enc == "IMM8":
            return kinds == ["imm"]
        if enc in ("R_IMM8", "R_IMM16"):
            return kinds == ["reg", "imm"]
        if enc == "R_R":
            return kinds == ["reg", "reg"]
        if enc == "R_ADDR16":
            return sorted(kinds) == ["mem", "reg"]
        if enc == "ADDR16":
            return kinds in (["imm"], ["mem"])
        return False

    matches = [s for s in candidates if shape_ok(s)]
    if not matches:
        shapes = ", ".join(f"{s.mnemonic} ({s.encoding})" for s in candidates)
        raise AssemblerError(
            line_no, f"invalid operands for {mnemonic}; valid forms: {shapes}")
    if len(matches) > 1:
        # Prefer the IMM/REG variant matching the trailing operand kind
        trailing = operands[-1].kind
        keyed = [s for s in matches
                 if (trailing == "reg") == s.mnemonic.endswith("_REG")]
        if len(keyed) == 1:
            return keyed[0]
        raise AssemblerError(
            line_no, f"ambiguous instruction {mnemonic}; "
            f"use one of: {', '.join(s.mnemonic for s in matches)}")
    return matches[0]


def _parse_data_items(text: str, unit: int,
                      line_no: int) -> List[Tuple[str, object]]:
    """Parse db/dw items: strings, numbers, N dup(x). Symbols allowed in dw."""
    items: List[Tuple[str, object]] = []
    for part in _split_operands(text, line_no):
        m = _DUP_RE.match(part)
        if m:
            count = int(m.group(1))
            if count <= 0:
                raise AssemblerError(line_no, "dup count must be positive")
            num = _parse_number(m.group(2))
            if num is None:
                raise AssemblerError(
                    line_no, f"dup value must be numeric: {m.group(2)}")
            items.append(("dup", (count, num)))
            continue
        if len(part) >= 2 and part.startswith('"') and part.endswith('"'):
            items.append(("string", part[1:-1]))
            continue
        num = _parse_number(part)
        if num is not None:
            items.append(("num", num))
            continue
        if unit == 2 and _SYMBOL_RE.match(part):
            items.append(("sym", part))
            continue
        raise AssemblerError(line_no, f"invalid data item: {part}")
    if not items:
        raise AssemblerError(line_no, "data directive with no items")
    return items


def _data_size(items: List[Tuple[str, object]], unit: int) -> int:
    size = 0
    for kind, value in items:
        if kind == "string":
            size += len(value) * unit
        elif kind == "dup":
            size += value[0] * unit
        else:
            size += unit
    return size


# --- Pass 1: parse -----------------------------------------------------------

def _parse(source: str) -> Tuple[List[_Statement], Dict[str, int],
                                 Dict[str, int], List[str]]:
    """Parse statements, collect labels and equ constants, assign addresses."""
    statements: List[_Statement] = []
    labels: Dict[str, int] = {}
    constants: Dict[str, int] = {}
    errors: List[str] = []
    address = DEFAULT_ORIGIN
    seen_code = False

    for line_no, raw_line in enumerate(source.splitlines(), 1):
        line = _strip_comment(raw_line).strip()
        if not line:
            continue
        try:
            # name equ value
            m = _EQU_RE.match(line)
            if m:
                num = _parse_number(m.group(2))
                if num is None:
                    raise AssemblerError(
                        line_no, f"equ value must be numeric: {m.group(2)}")
                if m.group(1) in constants:
                    raise AssemblerError(
                        line_no, f"duplicate constant: {m.group(1)}")
                constants[m.group(1)] = num
                continue

            # label: (rest of line may continue)
            m = _LABEL_RE.match(line)
            if m:
                name = m.group(1)
                if name in labels:
                    raise AssemblerError(line_no, f"duplicate label: {name}")
                if name.upper() in _BASE_TABLE or name.upper() in MNEMONICS:
                    raise AssemblerError(
                        line_no, f"label shadows mnemonic: {name}")
                labels[name] = address
                line = line[m.end():].strip()
                if not line:
                    continue

            # NASM-style data label without colon:  msg db "Hi", 0
            first, _, after_first = line.partition(" ")
            second = (after_first.strip().split(" ", 1)[0].lower()
                      if after_first.strip() else "")
            if (second in ("db", "dw")
                    and _SYMBOL_RE.match(first)
                    and first.upper() not in _BASE_TABLE
                    and first.upper() not in MNEMONICS):
                if first in labels:
                    raise AssemblerError(line_no, f"duplicate label: {first}")
                labels[first] = address
                line = after_first.strip()

            token, _, rest = line.partition(" ")
            lower = token.lower()
            rest = rest.strip()

            if lower == "section":
                if not rest:
                    raise AssemblerError(line_no, "section needs a name")
                statements.append(_Statement("section", line_no,
                                             raw_line.strip()))
                continue
            if lower == "org":
                num = _parse_number(rest)
                if num is None or not (0 <= num <= 0xFFFF):
                    raise AssemblerError(line_no, f"invalid org address: {rest}")
                if seen_code:
                    raise AssemblerError(
                        line_no, "org must appear before any code or data")
                address = num
                statements.append(_Statement("org", line_no, raw_line.strip(),
                                             org_value=num))
                continue
            if lower in ("db", "dw"):
                unit = 1 if lower == "db" else 2
                items = _parse_data_items(rest, unit, line_no)
                statements.append(_Statement("data", line_no, raw_line.strip(),
                                             data_unit=unit, data_items=items))
                address += _data_size(items, unit)
                seen_code = True
                continue

            operands = ([_parse_operand(tok, line_no)
                         for tok in _split_operands(rest, line_no)]
                        if rest else [])
            spec = _select_spec(token, operands, line_no)
            statements.append(_Statement("instr", line_no, raw_line.strip(),
                                         spec=spec, operands=operands))
            address += ENCODING_SIZES[spec.encoding]
            seen_code = True
        except AssemblerError as exc:
            errors.append(str(exc))

    return statements, labels, constants, errors


# --- Pass 2: encode ------------------------------------------------------------

def _resolve(op: _Operand, labels: Dict[str, int],
             constants: Dict[str, int], line_no: int) -> int:
    if not op.symbol:
        return op.value
    if op.symbol in labels:
        return labels[op.symbol]
    if op.symbol in constants:
        return constants[op.symbol]
    raise AssemblerError(line_no, f"undefined symbol: {op.symbol}")


def _check_range(value: int, bits: int, line_no: int) -> int:
    lo = -(1 << (bits - 1))
    hi = (1 << bits) - 1
    if not (lo <= value <= hi):
        raise AssemblerError(
            line_no, f"value {value} does not fit in {bits} bits")
    return value & ((1 << bits) - 1)


def _encode(stmt: _Statement, labels: Dict[str, int],
            constants: Dict[str, int]) -> bytes:
    spec = stmt.spec
    ops = stmt.operands
    out = bytearray([spec.opcode])
    enc = spec.encoding
    if enc == "NONE":
        pass
    elif enc == "R":
        out.append(ops[0].reg)
    elif enc == "IMM8":
        out.append(_check_range(
            _resolve(ops[0], labels, constants, stmt.line_no), 8, stmt.line_no))
    elif enc == "R_IMM8":
        out.append(ops[0].reg)
        out.append(_check_range(
            _resolve(ops[1], labels, constants, stmt.line_no), 8, stmt.line_no))
    elif enc == "R_IMM16":
        out.append(ops[0].reg)
        out += _check_range(
            _resolve(ops[1], labels, constants, stmt.line_no),
            16, stmt.line_no).to_bytes(2, "little")
    elif enc == "R_R":
        dst, src = ops[0].reg, ops[1].reg
        out.append(src)   # VM fetches [src] then [dst] (see opcode_mov_reg)
        out.append(dst)
    elif enc == "R_ADDR16":
        reg_op = next(o for o in ops if o.kind == "reg")
        mem_op = next(o for o in ops if o.kind == "mem")
        out.append(reg_op.reg)
        out += _check_range(
            _resolve(mem_op, labels, constants, stmt.line_no),
            16, stmt.line_no).to_bytes(2, "little")
    elif enc == "ADDR16":
        out += _check_range(
            _resolve(ops[0], labels, constants, stmt.line_no),
            16, stmt.line_no).to_bytes(2, "little")
    else:  # pragma: no cover - guarded by _select_spec
        raise AssemblerError(stmt.line_no, f"unsupported encoding: {enc}")
    return bytes(out)


def _encode_data(stmt: _Statement, labels: Dict[str, int],
                 constants: Dict[str, int]) -> bytes:
    out = bytearray()
    unit = stmt.data_unit
    for kind, value in stmt.data_items:
        if kind == "string":
            if unit == 1:
                out += value.encode("latin-1")
            else:
                out += b"".join(ord(c).to_bytes(2, "little") for c in value)
        elif kind == "dup":
            count, num = value
            out += (_check_range(num, unit * 8, stmt.line_no)
                    .to_bytes(unit, "little") * count)
        elif kind == "sym":
            resolved = labels.get(value, constants.get(value))
            if resolved is None:
                raise AssemblerError(
                    stmt.line_no, f"undefined symbol: {value}")
            out += _check_range(resolved, 16, stmt.line_no).to_bytes(2, "little")
        else:  # num
            out += (_check_range(value, unit * 8, stmt.line_no)
                    .to_bytes(unit, "little"))
    return bytes(out)


def assemble(source: str, origin: int = DEFAULT_ORIGIN) -> AssemblyResult:
    """Assemble Vesper source into VM bytecode (two passes)."""
    statements, labels, constants, errors = _parse(source)

    # Labels were recorded relative to DEFAULT_ORIGIN (or an explicit org,
    # which already made them absolute). Only rebase when the caller asked
    # for a different origin and there is no explicit org directive.
    explicit_org = next((s.org_value for s in statements if s.kind == "org"),
                        None)
    base = explicit_org if explicit_org is not None else origin
    if explicit_org is None and base != DEFAULT_ORIGIN:
        shift = base - DEFAULT_ORIGIN
        labels = {name: addr + shift for name, addr in labels.items()}

    warnings: List[str] = []
    listing: List[ListingLine] = []
    bytecode = bytearray()
    address = base
    stats = {"lines": len(source.splitlines()), "instructions": 0,
             "labels": len(labels), "data_bytes": 0,
             "sections": sum(1 for s in statements if s.kind == "section")}

    for stmt in statements:
        if stmt.kind in ("section", "org"):
            continue
        try:
            if stmt.kind == "instr":
                encoded = _encode(stmt, labels, constants)
                stats["instructions"] += 1
                if not stmt.spec.implemented:
                    warnings.append(
                        f"line {stmt.line_no}: {stmt.spec.mnemonic} (0x"
                        f"{stmt.spec.opcode:02X}) encodes fine but has no "
                        f"handler in the VM yet - it will not execute")
            else:
                encoded = _encode_data(stmt, labels, constants)
                stats["data_bytes"] += len(encoded)
            listing.append(ListingLine(address, encoded, stmt.raw))
            bytecode += encoded
            address += len(encoded)
        except AssemblerError as exc:
            errors.append(str(exc))

    if not errors and len(bytecode) > MAX_PROGRAM_SIZE:
        errors.append(
            f"program is {len(bytecode)} bytes; the VM loader accepts at "
            f"most {MAX_PROGRAM_SIZE}")

    return AssemblyResult(
        success=not errors,
        bytecode=bytes(bytecode) if not errors else b"",
        origin=base,
        labels=labels,
        warnings=warnings,
        errors=errors,
        listing=listing,
        stats=stats,
    )


def build_vsp_container(bytecode: bytes,
                        version: int = VSP_VERSION) -> bytes:
    """Wrap bytecode in the 16-byte VSP header the VM loader expects.

    Layout (vm_loader.asm / vm_check_vsp_signature):
        offset 0:  "VESP" magic (4 bytes)
        offset 4:  version dword (>= 1)
        offset 8:  program size qword
        offset 16: program bytes (loaded at PROGRAM_LOAD_ADDR = 0x1000)
    """
    header = bytearray()
    header += VSP_MAGIC
    header += version.to_bytes(4, "little")
    header += len(bytecode).to_bytes(8, "little")
    return bytes(header) + bytecode


def listing_text(result: AssemblyResult) -> str:
    """Human-readable assembly listing for build output / .map files."""
    lines = [f"; origin = 0x{result.origin:04X}"]
    lines += (line.format() for line in result.listing)
    return "\n".join(lines)



# --- CLI ---------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="Assemble a Vesper .vsp source file into VM bytecode")
    parser.add_argument("input", help="Vesper assembly source (.vsp)")
    parser.add_argument("-o", "--output", required=True, help="output file")
    parser.add_argument(
        "--format", choices=("vsp", "raw"), default="vsp",
        help="vsp = 16-byte-header container loadable by the VM runtime "
             "(default); raw = bare bytecode")
    parser.add_argument(
        "--origin", default="0x1000",
        help="base address for label resolution "
             "(default: 0x1000, the VM loader address)")
    parser.add_argument("--listing", action="store_true",
                        help="print the assembly listing to stdout")
    args = parser.parse_args(argv)

    with open(args.input, "r") as fh:
        source = fh.read()

    origin = _parse_number(args.origin)
    if origin is None:
        print(f"error: invalid --origin value: {args.origin}", file=sys.stderr)
        return 1

    result = assemble(source, origin=origin)
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if not result.success:
        for error in result.errors:
            print(f"error: {error}", file=sys.stderr)
        return 1

    payload = (build_vsp_container(result.bytecode)
               if args.format == "vsp" else result.bytecode)
    with open(args.output, "wb") as fh:
        fh.write(payload)

    if args.listing:
        print(listing_text(result))
    print(f"assembled {result.stats['instructions']} instructions, "
          f"{len(result.bytecode)} bytes -> {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

