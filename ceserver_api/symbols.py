"""Names of functions and variables, from the ELF files of the modules. Needs pyelftools and numpy."""
from __future__ import annotations

import io
import logging
from typing import TYPE_CHECKING

try:
    from elftools.elf.elffile import ELFFile
except ImportError as exc:
    raise ImportError("This part of ceserver-api needs its 'tools' extra: pyelftools is missing") from exc

from .addresses import AddressExpression, Modules
from .errors import CEServerError, OperationFailedError
from .search import np

if TYPE_CHECKING:
    from .client import CEServerClient

MAX_NAME = 512


class ElfSymbols:
    """Functions and objects of one ELF file, with addresses relative to where it is loaded."""

    def __init__(self, content: bytes):
        try:
            elf = ELFFile(io.BytesIO(content))
            loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
            low = min(s["p_vaddr"] - s["p_vaddr"] % 4096 for s in loads)
            little, wide = elf.little_endian, elf.elfclass == 64
            tables = []
            for section in elf.iter_sections():
                # Taken from the file as they are: never more than its own size, whatever it says
                if section["sh_type"] in ("SHT_SYMTAB", "SHT_DYNSYM") and len(tables) < 2:
                    strings = elf.get_section(section["sh_link"])
                    if not (section["sh_flags"] | strings["sh_flags"]) & 0x800:  # compressed: not a usual one
                        tables.append(tuple(content[s["sh_offset"]:s["sh_offset"] + s["sh_size"]]
                                            for s in (section, strings)))
        except Exception as exc:  # the file comes from the target: pyelftools may fail in many ways
            raise OperationFailedError(f"Not a usable ELF file: {exc}") from exc
        if not little:
            raise OperationFailedError("Big endian files are not supported")
        layout = np.dtype([("name", "<u4"), ("info", "u1"), ("other", "u1"), ("section", "<u2"),
                           ("value", "<u8"), ("size", "<u8")] if wide else
                          [("name", "<u4"), ("value", "<u4"), ("size", "<u4"), ("info", "u1"),
                           ("other", "u1"), ("section", "<u2")])
        self.addresses: dict[str, int] = {}
        entries: dict[int, tuple[int, str]] = {}
        for raw, strings in tables:
            table = np.frombuffer(raw, layout, len(raw) // layout.itemsize)
            kinds = table["info"] & 15
            chosen = table[((kinds == 1) | (kinds == 2) | (kinds == 10)) & (table["section"] != 0) & (table["value"] >= low)]
            for start, value, size in zip(chosen["name"].tolist(), chosen["value"].tolist(), chosen["size"].tolist()):
                end = strings.find(b"\0", start, start + MAX_NAME)
                name = strings[start:end if end != -1 else start + MAX_NAME].decode("utf-8", "replace")
                if name:
                    self.addresses.setdefault(name, value - low)
                    entries.setdefault(value - low, (size, name))
        self._starts = np.array(sorted(entries), "<u8")
        self._entries = [entries[start] for start in self._starts.tolist()]

    def __len__(self) -> int:
        return len(self._entries)

    def at(self, offset: int) -> tuple[str, int] | None:
        """``(name, distance from its start)`` of the symbol that holds *offset*."""
        i = int(np.searchsorted(self._starts, np.uint64(offset), "right")) - 1
        if i < 0:
            return None
        size, name = self._entries[i]
        distance = offset - int(self._starts[i])
        return (name, distance) if distance < max(size, 1) else None


class Symbols:
    """Symbols of the process opened by *client*. Files are downloaded when first needed.

    Names are given as they are in the file: C++ names are mangled.
    """

    def __init__(self, client: CEServerClient, *, max_file_size: int = 64 * 1024 * 1024):
        self.log = logging.getLogger(__name__)
        self.client = client
        self.max_file_size = max_file_size
        self.modules = Modules(client.enumerate_modules())
        self._loaded: dict[str, ElfSymbols | None] = {}

    def module(self, name: str) -> ElfSymbols | None:
        """Symbols of a module, or None if its file cannot be read."""
        module = self.modules.get(name)
        path = module.path
        if self.modules.get(path) is not module:  # a library inside another file
            return None
        if path not in self._loaded:
            try:
                self._loaded[path] = ElfSymbols(self.client.read_module_file(path, self.max_file_size))
            except CEServerError as exc:
                self.log.info("No symbols for %s: %s", path, exc)
                self._loaded[path] = None
        return self._loaded[path]

    def describe(self, address: int) -> str | None:
        """``libc.so.6!malloc+0x12``, else ``libc.so.6+0x1234``, else None."""
        module = self.modules.find(address)
        if module is None:
            return None
        label = self.modules.label(module)
        symbols = self.module(label)
        found = symbols.at(address - module.base) if symbols else None
        if found is None:
            return str(AddressExpression(label, address - module.base))
        name, distance = found
        return f"{label}!{name}" + (f"+{distance:#x}" if distance else "")

    def find(self, name: str, module: str | None = None) -> int:
        """Address of a symbol, in one module or in the first that has it."""
        candidates = [module] if module else dict.fromkeys(m.path for m in self.modules.items)
        for candidate in candidates:
            symbols = self.module(candidate)
            if symbols and name in symbols.addresses:
                return self.modules.base(candidate) + symbols.addresses[name]
        raise OperationFailedError(f"No symbol is named {name!r}")
