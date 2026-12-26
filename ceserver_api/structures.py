"""Describe a block of memory as fields: guess their types, compare instances, export to C."""
from __future__ import annotations

import math
import re
import struct
from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .scanner import VALUE_TYPES

if TYPE_CHECKING:
    from .client import CEServerClient
    from .data_classes import MemoryRegion

FIELD_TYPES = (*VALUE_TYPES, "pointer", "text", "bytes")
MAX_SIZE = 64 * 1024
_C_TYPES = {"int8": "int8_t", "uint8": "uint8_t", "int16": "int16_t", "uint16": "uint16_t", "int32": "int32_t",
            "uint32": "uint32_t", "int64": "int64_t", "uint64": "uint64_t", "float": "float", "double": "double"}


@dataclass
class Field:
    offset: int
    type: str
    name: str = ""
    #: Bytes, for ``text`` and ``bytes``.
    length: int = 0
    #: Why this type was guessed, and how sure it is (0 to 1). Not saved.
    reason: str = field(default="", compare=False)
    confidence: float = field(default=1.0, compare=False)

    def size(self, pointer_size: int = 8) -> int:
        if self.type in VALUE_TYPES:
            return VALUE_TYPES[self.type].size
        return pointer_size if self.type == "pointer" else self.length

    def decode(self, data: bytes, pointer_size: int = 8) -> int | float | str | bytes | None:
        """Value of this field in the bytes of a whole structure. None if they are missing."""
        raw = data[self.offset:self.offset + self.size(pointer_size)]
        if len(raw) < self.size(pointer_size):
            return None
        if self.type in VALUE_TYPES:
            return VALUE_TYPES[self.type].unpack(raw)
        if self.type == "pointer":
            return int.from_bytes(raw, "little")
        return raw.split(b"\0", 1)[0].decode("utf-8", "replace") if self.type == "text" else raw


@dataclass
class Structure:
    name: str
    size: int
    fields: list[Field] = field(default_factory=list)
    pointer_size: int = 8

    def __post_init__(self):
        if not 0 < self.size <= MAX_SIZE:
            raise ValueError(f"A structure holds 1 to {MAX_SIZE} bytes")
        for item in self.fields:
            if item.type not in FIELD_TYPES or item.offset < 0 or \
                    not 0 < item.size(self.pointer_size) <= self.size - item.offset:
                raise ValueError(f"Invalid field at offset {item.offset}: {item.type}")
        self.fields.sort(key=lambda f: f.offset)

    def read(self, client: CEServerClient, address: int) -> list[tuple[Field, Any]]:
        """Each field with its value, None where memory cannot be read."""
        data = client.read_bytes(address, self.size) or b""
        return [(item, item.decode(data, self.pointer_size)) for item in self.fields]

    def compare(self, client: CEServerClient, addresses: Sequence[int]) -> list[tuple[Field, list[Any], bool]]:
        """Each field, its value in every instance, and whether they all agree."""
        blocks = [data or b"" for data in client.read_many([(a, self.size) for a in addresses])]
        rows = []
        for item in self.fields:
            values = [item.decode(data, self.pointer_size) for data in blocks]
            rows.append((item, values, all(v == values[0] for v in values)))
        return rows

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "size": self.size, "pointer_size": self.pointer_size, "fields": [
            {"offset": f.offset, "type": f.type, "name": f.name, **({"length": f.length} if f.length else {})}
            for f in self.fields]}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Structure:
        return cls(str(data["name"]), int(data["size"]), [
            Field(int(f["offset"]), str(f["type"]), str(f.get("name", "")), int(f.get("length", 0)))
            for f in data["fields"]], int(data.get("pointer_size", 8)))

    def to_c(self) -> str:
        """A C declaration, with the gaps between fields filled by padding."""
        lines, position, used = [], 0, set()
        for item in self.fields:
            if item.offset < position:
                lines.append(f"    /* overlapping field at {item.offset:#x} left out */")
                continue
            if item.offset > position:
                lines.append(f"    uint8_t _gap_{position:x}[{item.offset - position}];")
            name = re.sub(r"\W", "_", item.name, flags=re.ASCII) or f"field_{item.offset:x}"
            if name[0].isdigit() or name in used:
                name = f"field_{item.offset:x}"
            used.add(name)
            if item.type in _C_TYPES:
                text = f"{_C_TYPES[item.type]} {name};"
            elif item.type == "pointer":
                text = f"void *{name};" if self.pointer_size == 8 else f"uint32_t {name}; /* pointer */"
            else:
                text = f"{'char' if item.type == 'text' else 'uint8_t'} {name}[{item.length}];"
            lines.append(f"    {text:<32} /* {item.offset:#x} */")
            position = item.offset + item.size(self.pointer_size)
        if position < self.size:
            lines.append(f"    uint8_t _gap_{position:x}[{self.size - position}];")
        title = re.sub(r"\W", "_", self.name, flags=re.ASCII) or "structure"
        return f"struct __attribute__((packed)) {title} {{\n" + "\n".join(lines) + "\n};\n"


class _Mapped:
    def __init__(self, regions: Sequence[MemoryRegion]):
        self.regions = sorted(regions, key=lambda r: r.base)
        self.starts = [r.base for r in self.regions]

    def __contains__(self, address: int) -> bool:
        i = bisect_right(self.starts, address) - 1
        return i >= 0 and address < self.regions[i].end


def _plausible_float(value: float, low: float, high: float) -> bool:
    return value == 0 or (math.isfinite(value) and low <= abs(value) <= high)


def _text_length(data: bytes) -> int:
    """Length of the printable text at the start of *data*, 0 if it is not one."""
    end = data.find(b"\0")
    text = data if end == -1 else data[:end]
    if len(text) < 3 or end == -1:
        return 0
    try:
        return len(text) if text.decode("utf-8").isprintable() else 0
    except UnicodeDecodeError:
        return 0


def guess_structure(client: CEServerClient, addresses: Sequence[int], size: int = 256, *,
                    name: str = "structure") -> Structure:
    """Guess the fields of the block at each address, which all hold the same kind of object.

    Give several instances when you can: a type must then make sense in all of
    them, which removes most of the doubt. The result is a starting point, to be
    corrected by hand.
    """
    if not addresses:
        raise ValueError("At least one address is needed")
    if not 4 <= size <= MAX_SIZE:
        raise ValueError(f"size must be between 4 and {MAX_SIZE}")
    blocks = [data for data in client.read_many([(a, size) for a in addresses]) if data]
    if not blocks:
        raise ValueError("None of these addresses can be read")
    size = min(map(len, blocks))
    width = client.pointer_size
    mapped = _Mapped(client.enumerate_regions())
    fields: list[Field] = []
    offset = 0
    while offset + 4 <= size:
        item = _guess(blocks, offset, size, width, mapped)
        fields.append(item)
        offset += max(4, -(-item.size(width) // 4) * 4)
    return Structure(name, size, fields, width)


def _guess(blocks: list[bytes], offset: int, size: int, width: int, mapped: _Mapped) -> Field:
    def values(code: str) -> list:
        return [struct.unpack_from("<" + code, block, offset)[0] for block in blocks]

    several = 0.1 * (len(blocks) > 1)
    if offset % width == 0 and offset + width <= size:
        pointers = values("Q" if width == 8 else "I")
        set_ones = [p for p in pointers if p]
        if set_ones and all(p >= 0x10000 and p in mapped for p in set_ones):
            return Field(offset, "pointer", reason="leads to mapped memory", confidence=0.85 + several)
    lengths = [_text_length(block[offset:size]) for block in blocks]
    if any(lengths) and all(n or not block[offset] for n, block in zip(lengths, blocks)):
        length = -(-(max(lengths) + 1) // 4) * 4
        # Zeros behind the text are most likely the rest of its buffer
        while offset + length + 4 <= size and all(not any(b[offset + length:offset + length + 4]) for b in blocks):
            length += 4
        return Field(offset, "text", length=min(length, size - offset), reason="printable characters",
                     confidence=0.8 + several)
    words = values("i")
    floats = values("f")
    if not any(words):
        if offset % 8 == 0 and offset + 8 <= size:
            doubles = values("d")
            if any(doubles) and all(_plausible_float(v, 1e-6, 1e12) for v in doubles):
                # Low half zero: a round double, unless the high half is a small integer
                return Field(offset, "double", reason="plausible number", confidence=0.6 + several)
        return Field(offset, "int32", reason="always zero", confidence=0.2)
    if all(abs(v) < 1 << 24 for v in words):
        return Field(offset, "int32", reason="small integer", confidence=0.7 + several)
    if all(_plausible_float(v, 1e-5, 1e8) for v in floats):
        return Field(offset, "float", reason="plausible number", confidence=0.7 + several)
    if offset % 8 == 0 and offset + 8 <= size:
        doubles = values("d")
        if any(doubles) and all(_plausible_float(v, 1e-6, 1e12) for v in doubles):
            return Field(offset, "double", reason="plausible number", confidence=0.7 + several)
        return Field(offset, "uint64", reason="nothing better fits", confidence=0.3)
    return Field(offset, "uint32", reason="nothing better fits", confidence=0.3)
