"""Save what was found: addresses, types, notes, signatures, structures. No extra needed."""
from __future__ import annotations

import json
import os
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .addresses import AddressExpression, Modules, resolve_all
from .errors import CEConnectionError, CEServerError, CETimeoutError
from .patterns import BytePattern
from .scanner import VALUE_TYPES
from .structures import Structure

if TYPE_CHECKING:
    from .client import CEServerClient

FORMAT = 1
MAX_FILE = 64 * 1024 * 1024
MAX_ENTRIES = 100_000
MAX_LENGTH = 4096
ENTRY_TYPES = (*VALUE_TYPES, "pointer", "text", "utf16", "bytes")


class ProjectError(CEServerError, ValueError):
    """A project or a table is damaged, too large, or holds something invalid."""


@dataclass
class Entry:
    name: str
    #: An address expression, see :mod:`ceserver_api.addresses`.
    address: str
    type: str = "int32"
    #: Bytes to read, for text, utf16 and bytes.
    length: int = 0
    notes: str = ""
    #: Names of the groups it is in, from the outside in.
    group: tuple[str, ...] = ()
    #: Finds the base of the address in another build, see :class:`ceserver_api.code.Signature`.
    signature: dict[str, Any] | None = None
    id: int = 0

    def __post_init__(self):
        if self.type not in ENTRY_TYPES:
            raise ProjectError(f"Unknown type {self.type!r}; expected one of {', '.join(ENTRY_TYPES)}")
        if not all(isinstance(text, str) for text in (self.name, self.address, self.notes, *self.group)):
            raise ProjectError("Names, notes and addresses must be text")
        self.group = tuple(self.group)
        self.address = str(AddressExpression.parse(self.address))
        if self.type in ("text", "utf16", "bytes"):
            self.length = self.length or (64 if self.type != "bytes" else 16)
            if type(self.length) is not int or not 0 < self.length <= MAX_LENGTH:
                raise ProjectError(f"length must be between 1 and {MAX_LENGTH}")
        else:
            self.length = 0
        if self.signature is not None:
            _check_signature(self.signature)

    @property
    def expression(self) -> AddressExpression:
        return AddressExpression.parse(self.address)

    def size(self, pointer_size: int = 8) -> int:
        if self.type in VALUE_TYPES:
            return VALUE_TYPES[self.type].size
        return pointer_size if self.type == "pointer" else self.length

    def decode(self, data: bytes | None, pointer_size: int = 8) -> int | float | str | bytes | None:
        size = self.size(pointer_size)
        if self.type in VALUE_TYPES or self.type == "pointer":
            if data is None or len(data) < size:
                return None
            return VALUE_TYPES[self.type].unpack(data) if self.type != "pointer" else int.from_bytes(data, "little")
        if data is None or self.type == "bytes":
            return data
        if self.type == "text":
            return data.split(b"\0", 1)[0].decode("utf-8", "replace")
        text = data[:len(data) & ~1].decode("utf-16-le", "replace")
        return text.split("\0", 1)[0]


def _check_signature(data: Any):
    """What :class:`ceserver_api.code.Signature` will need, checked without its dependencies."""
    try:
        BytePattern(data["pattern"])
        numbers = [data.get(key, 0) for key in ("addend", "operand", "second")]
        valid = isinstance(data["module"], str) and isinstance(data["pattern"], str) and \
            data.get("kind", "code") in ("code", "rip", "adrp") and all(type(n) is int for n in numbers) and \
            min(numbers[1:]) >= 0
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ProjectError("Invalid signature") from exc
    if not valid:
        raise ProjectError("Invalid signature")


@dataclass(frozen=True)
class LiveValue:
    entry: Entry
    #: None when the address cannot be resolved in this process.
    address: int | None
    #: None when it cannot be read.
    value: int | float | str | bytes | None


@dataclass
class Project:
    name: str = "project"
    #: Name of the process it is about, for information.
    process: str = ""
    notes: str = ""
    entries: list[Entry] = field(default_factory=list)
    structures: list[Structure] = field(default_factory=list)
    _last_id: int = field(default=0, repr=False, compare=False)

    def __post_init__(self):
        self._last_id = max((e.id for e in self.entries), default=0)

    def add(self, entry: Entry) -> Entry:
        """Add an entry and give it a number."""
        if len(self.entries) >= MAX_ENTRIES:
            raise ProjectError(f"A project holds at most {MAX_ENTRIES} entries")
        self._last_id += 1  # never given twice, even after a removal
        entry.id = self._last_id
        self.entries.append(entry)
        return entry

    def get(self, number: int) -> Entry:
        for entry in self.entries:
            if entry.id == number:
                return entry
        raise ProjectError(f"No entry has the number {number}")

    def update(self, number: int, **changes) -> Entry:
        """Replace some fields of an entry. Nothing changes if one of them is invalid."""
        current = self.get(number)
        updated = Entry(**{**asdict(current), **changes, "id": number})
        self.entries[self.entries.index(current)] = updated
        return updated

    def remove(self, number: int):
        self.entries.remove(self.get(number))

    def read(self, client: CEServerClient, entries: Iterable[Entry] | None = None,
             modules: Modules | None = None) -> list[LiveValue]:
        """Current address and value of the entries, with few network round trips."""
        chosen = list(self.entries if entries is None else entries)
        places = resolve_all(client, [entry.expression for entry in chosen], modules)
        width = client.pointer_size if any(e.type == "pointer" for e in chosen) else 8
        known = [i for i, place in enumerate(places) if place is not None]
        contents: dict[int, bytes | None] = dict(
            zip(known, client.read_many([(places[i], chosen[i].size(width)) for i in known])))
        return [LiveValue(entry, place, entry.decode(contents.get(i), width))
                for i, (entry, place) in enumerate(zip(chosen, places))]

    def relocate(self, client: CEServerClient) -> list[tuple[Entry, str, str]]:
        """After an update of the program: find the base of each signed entry again.

        Returns ``(entry, old address, new address)`` for those that moved, and
        ``(entry, old address, "")`` for signatures that no longer match. Needs
        the ``tools`` extra.
        """
        from .code import Signature
        modules = Modules(client.enumerate_modules())
        report = []
        for entry in self.entries:
            if entry.signature is None:
                continue
            old = entry.address
            try:
                base = modules.describe(Signature.from_dict(entry.signature).find(client))
            except (CEConnectionError, CETimeoutError):
                raise  # says nothing about the signature
            except (CEServerError, ValueError):
                base = None
            if base is None:
                report.append((entry, old, ""))
                continue
            found = AddressExpression.parse(base)
            entry.address = str(AddressExpression(found.module, found.offset, entry.expression.offsets))
            if entry.address != old:
                report.append((entry, old, entry.address))
        return report

    # Files

    def to_dict(self) -> dict[str, Any]:
        return {"format": FORMAT, "name": self.name, "process": self.process, "notes": self.notes,
                "entries": [{k: v for k, v in asdict(e).items() if v or k in ("id", "name", "address", "type")}
                            for e in self.entries],
                "structures": [s.to_dict() for s in self.structures]}

    @classmethod
    def from_dict(cls, data: Any) -> Project:
        try:
            if data["format"] != FORMAT:
                raise ProjectError(f"Unknown project format {data['format']!r}")
            if len(data["entries"]) > MAX_ENTRIES:
                raise ProjectError(f"A project holds at most {MAX_ENTRIES} entries")
            project = cls(str(data["name"]), str(data.get("process", "")), str(data.get("notes", "")))
            allowed = Entry.__dataclass_fields__
            numbers: set[int] = set()
            for item in data["entries"]:
                number = item.get("id")
                entry = project.add(Entry(**{k: v for k, v in item.items() if k in allowed}))
                if type(number) is int and 0 < number < 2 ** 31 and number not in numbers:
                    entry.id = number
                    project._last_id = max(project._last_id, number)
                numbers.add(entry.id)
            project.structures = [Structure.from_dict(s) for s in data.get("structures", [])]
        except ProjectError:
            raise
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ProjectError(f"Damaged project: {exc!r}") from exc
        return project

    def save(self, path: str | os.PathLike):
        """Write the project. The previous file stays whole if this is interrupted."""
        target = Path(path)
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_text(json.dumps(self.to_dict(), indent=1, ensure_ascii=False), encoding="utf-8")
        temporary.replace(target)

    @classmethod
    def load(cls, path: str | os.PathLike) -> Project:
        if Path(path).stat().st_size > MAX_FILE:
            raise ProjectError("This file is too large to be a project")
        try:
            return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ProjectError(f"Not a project: {exc}") from exc
