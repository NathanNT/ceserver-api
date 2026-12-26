"""Addresses that survive a restart: ``libgame.so+0x1234``, ``[[libgame.so+0x10]+0x8]+0x4``."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .data_classes import Architecture
from .display import clean
from .errors import CEServerError

if TYPE_CHECKING:
    from .client import CEServerClient
    from .data_classes import ModuleInfo

_SHIFT = re.compile(r"([+-])\s*(0[xX][0-9a-fA-F]+|[0-9]+)$")
_HEXADECIMAL = re.compile(r"0[xX][0-9a-fA-F]+")
MAX_LENGTH = 1024
MAX_DEPTH = 32


class AddressError(CEServerError, ValueError):
    """An address expression is malformed, or cannot be resolved in this process."""


@dataclass(frozen=True)
class AddressExpression:
    """A base, relative to a module or absolute, then pointers to follow.

    Each entry of ``offsets`` means "read the pointer here, then add this", as
    in Cheat Engine. Text form: ``[[module+0x10]+0x8]+0x4``.
    """
    module: str | None
    offset: int
    offsets: tuple[int, ...] = ()

    @classmethod
    def parse(cls, text: str | int) -> AddressExpression:
        if isinstance(text, int):
            return cls(None, _checked(text))
        if len(text) > MAX_LENGTH:
            raise AddressError("This address is too long")
        rest, depth = text.strip(), 0
        while rest.startswith("["):
            rest, depth = rest[1:].lstrip(), depth + 1
        if depth > MAX_DEPTH:
            raise AddressError("Too many pointers")
        offsets = []
        for _ in range(depth):
            rest, closing, tail = rest.rpartition("]")
            before, shift = _split(tail)
            if not closing or before:
                raise AddressError(f"Malformed address: {text!r}")
            offsets.append(shift)
        base, offset = _split(rest)
        if not base or "[" in rest or "]" in rest or re.fullmatch(r"[0-9a-fA-F]+", base):  # "400000": decimal or not?
            raise AddressError(f"Malformed address: {text!r}. Write 0x1234, module+0x1234 or [module+0x10]+0x8")
        if _HEXADECIMAL.fullmatch(base):
            return cls(None, _checked(int(base, 16) + offset), tuple(reversed(offsets)))
        return cls(base, offset, tuple(reversed(offsets)))

    def __str__(self) -> str:
        if self.module is None:
            text = f"{self.offset:#x}"
        elif self.offset or _SHIFT.search(self.module):  # "lib-2" alone would read as lib minus 2
            text = self.module + _plus(self.offset)
        else:
            text = self.module
        for offset in self.offsets:
            text = f"[{text}]{_plus(offset) if offset else ''}"
        return text

    def base(self, modules: Modules | None) -> int:
        """Address of the base, before any pointer is followed."""
        if self.module is None:
            return self.offset
        if modules is None:
            raise AddressError(f"The base of {self.module} is not known")
        return _checked(modules.base(self.module) + self.offset)

    def resolve(self, client: CEServerClient, modules: Modules | None = None) -> int:
        """Current address in the process opened by *client*."""
        if self.module is not None and modules is None:
            modules = Modules(client.enumerate_modules())
        address = client.resolve_pointer(self.base(modules), self.offsets)
        if address is None:
            raise AddressError(f"{self}: a pointer on the way is not valid")
        return _checked(address)


def _split(text: str) -> tuple[str, int]:
    """``"name + 0x10"`` -> ``("name", 16)``."""
    text = text.strip()
    match = _SHIFT.search(text)
    if match is None:
        return text, 0
    value = int(match[2], 16 if match[2][:2] in ("0x", "0X") else 10)
    return text[:match.start()].rstrip(), -value if match[1] == "-" else value


def _plus(offset: int) -> str:
    return f"{'-' if offset < 0 else '+'}{abs(offset):#x}"


def _checked(address: int) -> int:
    if not 0 <= address < 2 ** 64:
        raise AddressError("Address out of range")
    return address


class Modules:
    """Lookup of addresses in a list of modules, and of modules by name.

    A name must mean one module only. When two files share a name, it is the full
    path. When one file holds several libraries, as an Android APK does, all but
    the first are named after their place in it: ``base.apk@0x12000``.
    """

    def __init__(self, modules: Iterable[ModuleInfo]):
        self.items = sorted(modules, key=lambda m: m.base)
        self._ranges: list[tuple[int, int, ModuleInfo]] = []
        for module in self.items:
            # A later part of a module may lie inside its first one: keep the outermost
            if module.size and (not self._ranges or module.base >= self._ranges[-1][1]):
                self._ranges.append((module.base, module.end, module))
        self._starts = [low for low, _, _ in self._ranges]
        separate = {id(module) for _, _, module in self._ranges}
        first: dict[str, ModuleInfo] = {}
        for module in self.items:
            first.setdefault(module.path or module.name, module)
        shared = Counter(m.name for m in first.values())
        self._labels: dict[int, str] = {}
        self._named: dict[str, ModuleInfo] = {}
        for module in self.items:
            path = module.path or module.name
            if first[path] is module:
                label = module.name if shared[module.name] == 1 else path
                self._named.setdefault(path, module)
            elif id(module) in separate:
                label = f"{module.name if shared[module.name] == 1 else path}@{module.file_offset:#x}"
            else:
                continue
            self._labels[id(module)] = label
            self._named.setdefault(label, module)
            self._named.setdefault(clean(label), module)  # as shown by the tools
        self._ambiguous = {name for name, count in shared.items() if count > 1}

    @property
    def ranges(self) -> Sequence[tuple[int, int, ModuleInfo]]:
        return self._ranges

    def get(self, name: str) -> ModuleInfo:
        """The module with this exact name, or full path."""
        module = self._named.get(name)
        if module is None:
            raise AddressError(f"Several modules are named {name!r}: give the full path" if name in self._ambiguous
                               else f"No module is named exactly {name!r}")
        return module

    def base(self, name: str) -> int:
        return self.get(name).base

    def label(self, module: ModuleInfo) -> str:
        """The name to use for a module: see the class."""
        return self._labels.get(id(module), module.name)

    def find(self, address: int) -> ModuleInfo | None:
        i = bisect_right(self._starts, address) - 1
        return self._ranges[i][2] if i >= 0 and address < self._ranges[i][1] else None

    def describe(self, address: int) -> str | None:
        """``module+0x1234``, or None outside of every module."""
        module = self.find(address)
        return None if module is None else str(AddressExpression(self.label(module), address - module.base))


def resolve_all(client: CEServerClient, paths: Sequence[AddressExpression],
                modules: Modules | None = None) -> list[int | None]:
    """Resolve many expressions with few network round trips. None where one is not valid."""
    if modules is None and any(path.module is not None for path in paths):
        modules = Modules(client.enumerate_modules())
    current: list[int | None] = []
    for path in paths:
        try:
            current.append(path.base(modules))
        except ValueError:
            current.append(None)
    if not any(path.offsets for path in paths):
        return current
    size = client.pointer_size
    tagged = client.get_architecture() == Architecture.ARM64
    for level in range(max((len(path.offsets) for path in paths), default=0)):
        waiting = [i for i, path in enumerate(paths) if current[i] is not None and level < len(path.offsets)]
        places = sorted({current[i] for i in waiting})
        contents = dict(zip(places, client.read_many([(place, size) for place in places])))
        for i in waiting:
            data = contents[current[i]]
            value = int.from_bytes(data, "little") if data and len(data) == size else 0
            if tagged:
                value &= 0x00FF_FFFF_FFFF_FFFF
            address = value + paths[i].offsets[level]
            current[i] = address if value >= 0x10000 and 0 <= address < 2 ** 64 else None
    return current
