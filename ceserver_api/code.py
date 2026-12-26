"""Disassembly, and signatures that find code or data again in another build. Needs capstone and numpy."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from functools import lru_cache
from typing import TYPE_CHECKING, Any

try:
    import capstone
except ImportError as exc:
    raise ImportError("This part of ceserver-api needs its 'tools' extra: capstone is missing") from exc

from .addresses import Modules
from .data_classes import Architecture
from .errors import OperationFailedError
from .patterns import BytePattern
from .search import np

if TYPE_CHECKING:
    from .client import CEServerClient

MAX_MODULE_CODE = 512 * 1024 * 1024


@dataclass(frozen=True)
class Instruction:
    address: int
    data: bytes
    text: str
    #: Address computed from the instruction alone: branch target or RIP-relative operand.
    target: int | None = None

    @property
    def end(self) -> int:
        return self.address + len(self.data)


@lru_cache(maxsize=8)
def _engine(architecture: Architecture, thumb: bool = False) -> capstone.Cs:
    kind, mode = {
        Architecture.X86_64: (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        Architecture.I386: (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        Architecture.ARM64: (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
        Architecture.ARM: (capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM),
    }[architecture]
    engine = capstone.Cs(kind, mode)
    engine.detail = True
    return engine


def _is_x86(architecture: Architecture) -> bool:
    return architecture in (Architecture.X86_64, Architecture.I386)


def _target(instruction, architecture: Architecture) -> int | None:
    if _is_x86(architecture):
        if instruction.group(capstone.CS_GRP_JUMP) or instruction.group(capstone.CS_GRP_CALL):
            operand = instruction.operands[0] if instruction.operands else None
            if operand is not None and operand.type == capstone.x86.X86_OP_IMM:
                return operand.imm & (2 ** 64 - 1)
        for operand in instruction.operands:
            if operand.type == capstone.x86.X86_OP_MEM and operand.mem.base == capstone.x86.X86_REG_RIP:
                return (instruction.address + instruction.size + operand.mem.disp) & (2 ** 64 - 1)
        return None
    match = re.fullmatch(r"(?:b|bl|b\..+|cbn?z|tbn?z|adrp?|blx|bl?\w\w)", instruction.mnemonic)
    numbers = re.findall(r"#(0x[0-9a-f]+)", instruction.op_str)
    return int(numbers[-1], 16) if match and numbers else None


def decode(data: bytes, address: int, architecture: Architecture, *, thumb: bool = False,
           count: int = 0) -> list[Instruction]:
    """Disassemble bytes. Stops at the first invalid instruction, or after *count*."""
    return [Instruction(i.address, bytes(i.bytes), f"{i.mnemonic} {i.op_str}".strip(), _target(i, architecture))
            for i in _engine(architecture, thumb).disasm(data, address, count)]


def disassemble(client: CEServerClient, address: int, count: int = 20, *, thumb: bool = False) -> list[Instruction]:
    """Disassemble *count* instructions of the open process, or fewer if the code ends."""
    if not 1 <= count <= 100_000:
        raise ValueError("count must be between 1 and 100000")
    data = client.read_bytes(address, count * (15 if _is_x86(client.get_architecture()) else 4))
    return decode(data or b"", address, client.get_architecture(), thumb=thumb, count=count)


def _votes(data: bytes, position: int) -> Counter:
    """x86: where the instruction that ends at *position* may start, with a count of agreeing readings.

    Instructions have no marks, but readings that start at different bytes soon
    fall into step, so the true boundary is the one most of them pass through.
    """
    engine = _engine(Architecture.X86_64)
    votes: Counter = Counter()
    for start in range(max(0, position - 48), position):
        last = None
        for where, size, _, _ in engine.disasm_lite(data[start:position], start):
            last = where, where + size
        if last is not None and last[1] == position:
            votes[last[0]] += 1
    return votes


def instruction_before(client: CEServerClient, address: int, *, thumb: bool = False) -> Instruction | None:
    """The instruction that ends at *address*. On x86, a very likely guess."""
    architecture = client.get_architecture()
    if not _is_x86(architecture):
        size = 2 if thumb else 4
        found = decode(client.read_bytes(address - size, size) or b"", address - size, architecture, thumb=thumb)
        return found[0] if found else None
    low = max(0, address - 64)
    data = client.read_bytes(low, address - low)
    if data is None or len(data) < address - low:
        low = address - address % 4096
        data = client.read_bytes(low, address - low) if address > low else None
    if not data:
        return None
    if architecture == Architecture.I386:
        starts = [s for s in range(len(data) - 1, max(-1, len(data) - 16), -1)
                  if (found := decode(data[s:], low + s, architecture, count=1)) and found[0].end == address]
        start = starts[0] if starts else None
    else:
        votes = _votes(data, len(data))
        start = votes.most_common(1)[0][0] if votes else None
    return None if start is None else decode(data[start:], low + start, architecture, count=1)[0]


# Signatures

@dataclass(frozen=True)
class Signature:
    """A byte pattern, unique in the code of a module, and how to get an address from it."""
    module: str
    pattern: str
    #: "code": the address is the match plus ``addend``. "rip": it is what the 32-bit
    #: displacement at ``operand`` points to. "adrp": what the ARM64 instruction pair at
    #: ``operand`` and ``second`` computes. ``addend`` is added in every case.
    kind: str = "code"
    addend: int = 0
    operand: int = 0
    #: For "rip", the end of the instruction; for "adrp", the second instruction.
    second: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Signature:
        try:
            signature = cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})
            BytePattern(signature.pattern)
        except (TypeError, KeyError) as exc:
            raise ValueError("Invalid signature") from exc
        numbers = (signature.addend, signature.operand, signature.second)
        if signature.kind not in ("code", "rip", "adrp") or not all(type(n) is int for n in numbers) \
                or not isinstance(signature.module, str) or min(numbers[1:]) < 0:
            raise ValueError("Invalid signature")
        return signature

    def find(self, client: CEServerClient) -> int:
        """The address in the process as it is now. Fails unless the pattern matches exactly once."""
        code = _Code(client, self.module)
        found = code.matches(BytePattern(self.pattern), 2)
        if len(found) != 1:
            raise OperationFailedError(
                f"The signature matches {'nothing' if not found else 'several places'} in {self.module}")
        match = found[0]
        if self.kind == "code":
            return match + self.addend
        if self.kind == "rip":
            data = code.read(match + self.operand, 4)
            return match + self.second + int.from_bytes(data, "little", signed=True) + self.addend
        first = int.from_bytes(code.read(match + self.operand, 4), "little")
        second = int.from_bytes(code.read(match + self.second, 4), "little")
        page, low = _adrp_page(first, match + self.operand), _low12(second)
        if low is None or (first & 0x9F000000) != 0x90000000:
            raise OperationFailedError("The code at the signature has changed")
        return page + low + self.addend


class _Code:
    """Executable memory of one module."""

    def __init__(self, client: CEServerClient, name: str):
        module = Modules(client.enumerate_modules()).get(name)
        low, high = module.base, module.end
        self.name = name
        self.architecture = client.get_architecture()
        self.blobs: list[tuple[int, bytes]] = []
        total = 0
        for region in client.enumerate_regions():
            if region.executable and region.base < high and region.end > low:
                begin, end = max(region.base, low), min(region.end, high)
                total += end - begin
                if total > MAX_MODULE_CODE:
                    raise OperationFailedError(f"{name} holds too much code")
                data = client.read_bytes(begin, end - begin)
                if data:
                    self.blobs.append((begin, data))
        if not self.blobs:
            raise OperationFailedError(f"The code of {name} cannot be read")

    def matches(self, pattern: BytePattern, limit: int) -> list[int]:
        found = []
        for base, data in self.blobs:
            for offset in pattern.find_all(data):
                found.append(base + offset)
                if len(found) >= limit:
                    return found
        return found

    def read(self, address: int, size: int) -> bytes:
        for base, data in self.blobs:
            if base <= address and address + size <= base + len(data):
                return data[address - base:address - base + size]
        raise OperationFailedError(f"No code at {address:#x} in {self.name}")

    def after(self, address: int) -> bytes:
        for base, data in self.blobs:
            if base <= address < base + len(data):
                return data[address - base:address - base + 1024]
        raise OperationFailedError(f"No code at {address:#x} in {self.name}")


def _masked(instruction, architecture: Architecture, loose: bool) -> list[str]:
    """Bytes of an instruction in pattern form, without those a new build is likely to change."""
    text = ["%02X" % b for b in instruction.bytes]
    if _is_x86(architecture):
        def hide(offset, size):
            text[offset:offset + size] = ["??"] * size
        branch = instruction.group(capstone.CS_GRP_JUMP) or instruction.group(capstone.CS_GRP_CALL)
        relative = any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                       for o in instruction.operands)
        if instruction.disp_offset and (relative or instruction.disp_size == 4 or loose):
            hide(instruction.disp_offset, instruction.disp_size)
        if instruction.imm_offset and (branch or instruction.imm_size >= 4 or loose):
            hide(instruction.imm_offset, instruction.imm_size)
        return text
    if architecture == Architecture.ARM64:
        word = int.from_bytes(instruction.bytes, "little")
        if (word & 0x7C000000) == 0x14000000 or (word & 0x1F000000) == 0x10000000:  # b, bl, adr, adrp
            return ["??"] * 4
        if (word & 0x7E000000) in (0x34000000, 0x36000000) or (word & 0xFF000010) == 0x54000000:  # cbz, tbz, b.cond
            return ["??", "??", "??", text[3]]
        if (word & 0x7F800000) == 0x11000000 or (word & 0x3B000000) == 0x39000000:  # add, or load with an offset
            return [text[0], "??", "??", text[3]]
    return text


def _unique(code: _Code, address: int, minimum: int, maximum: int, loose: bool) -> str:
    """Shortest pattern of whole instructions from *address* that matches only there."""
    data = code.after(address)
    parts: list[str] = []
    candidates: list[int] | None = None
    for instruction in _engine(code.architecture).disasm(data, address):
        parts += _masked(instruction, code.architecture, loose)
        if len(parts) > maximum:
            break
        if len(parts) < minimum or all(p == "??" for p in parts):
            continue
        pattern = BytePattern(" ".join(parts))
        if candidates is None or len(candidates) >= 100_000:
            candidates = code.matches(pattern, 100_000)
        else:
            candidates = [c for c in candidates if c == address or
                          next(pattern.find_all(code.after(c)[:len(pattern)]), None) == 0]
        if candidates == [address]:
            while parts[-1] == "??":
                parts.pop()
            return " ".join(parts)
    raise OperationFailedError(
        f"No unique signature of {maximum} bytes at {address:#x}: the same code exists elsewhere, or it is not code")


def make_signature(client: CEServerClient, address: int, *, min_length: int = 12, max_length: int = 128,
                   loose: bool = False) -> Signature:
    """Signature of the code at *address*, which must be the start of an instruction.

    Bytes that depend on where things are placed become wildcards, so the
    signature still matches after changes elsewhere in the module.

    :param loose: also ignore small constants and structure offsets.
    """
    modules = Modules(client.enumerate_modules())
    module = modules.find(address)
    if module is None:
        raise OperationFailedError(f"{address:#x} is not in a module")
    code = _Code(client, modules.label(module))
    return Signature(code.name, _unique(code, address, min_length, max_length, loose))


def make_data_signature(client: CEServerClient, address: int, *, module: str | None = None, reach: int = 0,
                        min_length: int = 12, max_length: int = 128, loose: bool = False) -> Signature:
    """Signature of an instruction that refers to the global data at *address*.

    x86-64 and ARM64 only.

    :param module: whose code to search; default, the module that holds the address.
    :param reach: also accept instructions that refer to up to this many bytes
        before the address, as for a field of a global structure.
    """
    if module is None:
        modules = Modules(client.enumerate_modules())
        found = modules.find(address)
        if found is None:
            raise OperationFailedError(f"{address:#x} is not in a module: use a pointer path instead")
        module = modules.label(found)
    code = _Code(client, module)
    if code.architecture == Architecture.X86_64:
        references = _references_x86(code, address, reach)
    elif code.architecture == Architecture.ARM64:
        references = _references_arm64(code, address, reach)
    else:
        raise OperationFailedError("Data signatures only exist for x86-64 and ARM64")
    tried = 0
    for start, kind, operand, second, addend in references:
        tried += 1
        if tried > 200:
            break
        try:
            return Signature(module, _unique(code, start, max(min_length, second + 4 * (kind == "adrp")), max_length,
                                             loose), kind, addend, operand, second)
        except OperationFailedError:
            continue
    raise OperationFailedError(f"No instruction of {module} with a unique signature refers to {address:#x}"
                               if tried else f"No instruction of {module} refers to {address:#x}")


def find_references(client: CEServerClient, address: int, *, module: str | None = None,
                    limit: int = 1000) -> list[int]:
    """Instructions of a module that refer directly to global data at *address* (x86-64 and ARM64)."""
    if module is None:
        modules = Modules(client.enumerate_modules())
        found = modules.find(address)
        if found is None:
            raise OperationFailedError(f"{address:#x} is not in a module")
        module = modules.label(found)
    code = _Code(client, module)
    search = {Architecture.X86_64: _references_x86, Architecture.ARM64: _references_arm64}.get(code.architecture)
    if search is None:
        raise OperationFailedError("References can only be found in x86-64 and ARM64 code")
    found_at = []
    for start, *_ in search(code, address, 0):
        found_at.append(start)
        if len(found_at) >= limit:
            break
    return sorted(found_at)


def _references_x86(code: _Code, address: int, reach: int) -> Iterator[tuple[int, str, int, int, int]]:
    """``(instruction, kind, operand offset, end offset, addend)``, closest first."""
    candidates = []
    for number, (base, data) in enumerate(code.blobs):
        count = len(data) - 3
        if count <= 0:
            continue
        displacement = np.ndarray((count,), "<i4", data, 0, (1,)).astype("i8")
        # Distance from what the operand would point to, if no constant follows it
        distance = (address - base - 4) - (displacement + np.arange(count))
        for tail in (0, 1, 2, 4):  # size of the constant after the displacement
            for position in np.flatnonzero((distance >= tail) & (distance <= tail + reach)).tolist():
                candidates.append((int(distance[position]) - tail, tail, number, position))
    engine = _engine(Architecture.X86_64)
    for addend, tail, number, position in sorted(candidates):
        base, data = code.blobs[number]
        best = None
        for start in range(max(0, position - 9), position):
            instruction = next(engine.disasm(data[start:start + 15], base + start, 1), None)
            if instruction is None or instruction.disp_offset != position - start or instruction.disp_size != 4 \
                    or instruction.size != position - start + 4 + tail or not any(
                        o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                        for o in instruction.operands):
                continue
            votes = sum(_votes(data[max(0, start - 64):start], min(64, start)).values()) if start else 1
            if best is None or votes > best[0]:
                best = votes, start
        if best is not None:
            start = best[1]
            yield base + start, "rip", position - start, position - start + 4 + tail, addend


def _adrp_page(word: int, address: int) -> int:
    immediate = (word >> 5 & 0x7FFFF) << 2 | word >> 29 & 3
    if immediate & 1 << 20:
        immediate -= 1 << 21
    return (address & ~0xFFF) + (immediate << 12)


def _low12(word: int) -> int | None:
    """Offset added by the second half of an ARM64 address pair, or None if this is not one."""
    immediate = word >> 10 & 0xFFF
    if (word & 0xFFC00000) == 0x91000000:  # add
        return immediate
    if (word & 0x3B000000) == 0x39000000:  # load or store, scaled by its size
        scale = word >> 30
        if word & 1 << 26 and word & 1 << 23:  # 128-bit vector register
            scale = 4
        return immediate << scale
    return None


def _references_arm64(code: _Code, address: int, reach: int) -> Iterator[tuple[int, str, int, int, int]]:
    found = []
    for base, data in code.blobs:
        words = np.frombuffer(data, "<u4", len(data) // 4)
        for i in np.flatnonzero((words & 0x9F000000) == 0x90000000).tolist():
            word = int(words[i])
            page = _adrp_page(word, base + 4 * i)
            if not page <= address < page + 0x10000 + reach:
                continue
            register = word & 31
            for j in range(i + 1, min(i + 9, len(words))):
                follower = int(words[j])
                low = _low12(follower)
                if low is not None and follower >> 5 & 31 == register:
                    addend = address - page - low
                    if 0 <= addend <= reach:
                        found.append((addend, base + 4 * i, 4 * (j - i)))
                    break
    for addend, start, second in sorted(found):
        yield start, "adrp", 0, second, addend
