"""Import and export Cheat Engine tables (``.CT``).

A table is an XML file that may hold scripts, which Cheat Engine runs. It is
treated as untrusted here: addresses, types, names and structures are read, and
nothing else. Scripts are neither run nor kept, only reported. The parser
refuses document type declarations, and with them entity expansion and external
files. Needs defusedxml, in the ``tools`` extra.

Element names and conventions come from Cheat Engine's MemoryRecordUnit.pas,
OpenSave.pas and StructuresFrm2.pas.
"""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

try:
    from defusedxml import DefusedXmlException
    from defusedxml import ElementTree as SafeET
except ImportError as exc:
    raise ImportError("This part of ceserver-api needs its 'tools' extra: defusedxml is missing") from exc

from .addresses import AddressExpression
from .project import MAX_ENTRIES, MAX_LENGTH, Entry, Project, ProjectError
from .structures import Field, Structure

MAX_FILE = 32 * 1024 * 1024
MAX_DEPTH = 50
MAX_FIELDS = 100_000  # in a whole table
TABLE_VERSION = 45

_TO_TYPE = {"byte": ("uint8", "int8"), "2 bytes": ("uint16", "int16"), "4 bytes": ("uint32", "int32"),
            "8 bytes": ("uint64", "int64"), "float": ("float", "float"), "double": ("double", "double"),
            "pointer": ("pointer", "pointer"), "string": ("text", "text"), "unicode string": ("utf16", "utf16"),
            "array of byte": ("bytes", "bytes")}
_FROM_TYPE = {"int8": "Byte", "uint8": "Byte", "int16": "2 Bytes", "uint16": "2 Bytes", "int32": "4 Bytes",
              "uint32": "4 Bytes", "int64": "8 Bytes", "uint64": "8 Bytes", "float": "Float", "double": "Double",
              "pointer": "8 Bytes", "text": "String", "utf16": "String", "bytes": "Array of byte"}


@dataclass
class ImportedTable:
    project: Project
    #: ``(name, reason)`` of the entries left out.
    skipped: list[tuple[str, str]] = field(default_factory=list)
    #: Names of the scripts found in the table. They were not run, nor kept.
    scripts: list[str] = field(default_factory=list)


def import_table(path: str | os.PathLike) -> ImportedTable:
    source = Path(path)
    if source.stat().st_size > MAX_FILE:
        raise ProjectError("This table is too large")
    return parse_table(source.read_bytes(), source.stem)


def parse_table(content: bytes, name: str = "table") -> ImportedTable:
    """Read the content of a ``.CT`` file."""
    if len(content) > MAX_FILE:
        raise ProjectError("This table is too large")
    try:
        root = SafeET.fromstring(content, forbid_dtd=True)
    except DefusedXmlException as exc:
        raise ProjectError("Refused: this table contains a document type declaration") from exc
    except (ET.ParseError, ValueError, LookupError) as exc:
        raise ProjectError(f"Not a readable table: {exc}") from exc
    if root.tag != "CheatTable":
        raise ProjectError("Not a Cheat Engine table")
    table = ImportedTable(Project(name))
    if (root.findtext("LuaScript") or "").strip():
        table.scripts.append("Lua script of the table")
    for form in root.findall("Forms/*"):
        table.scripts.append(f"Form {form.tag}")
    table.project.notes = (root.findtext("Comments") or "").strip()[:100_000]
    entries = root.find("CheatEntries")
    if entries is not None:
        _read_entries(table, entries, (), None, 0)
    for item in root.findall("Structures/Structure"):
        _read_structure(table, item)
    return table


def _read_entries(table: ImportedTable, parent: ET.Element, group: tuple[str, ...],
                  origin: AddressExpression | None, depth: int):
    if depth > MAX_DEPTH:
        raise ProjectError("The groups of this table are nested too deeply")
    for item in parent.findall("CheatEntry"):
        name = (item.findtext("Description") or "").strip()
        if len(name) > 1 and name[0] == name[-1] == '"':
            name = name[1:-1]
        name = name[:1000] or "(no name)"
        kind = (item.findtext("VariableType") or "").strip().lower()
        address = None
        if item.find("AssemblerScript") is not None or kind == "auto assembler script":
            table.scripts.append(name)
        elif not (item.findtext("Address") or "").strip():
            if item.findtext("GroupHeader") != "1" and kind:
                table.skipped.append((name, "No address"))
        else:
            try:
                address = _read_address(item, origin)
                if item.findtext("GroupHeader") != "1":
                    table.project.add(_read_entry(item, name, kind, address, group))
            except ValueError as exc:
                table.skipped.append((name, str(exc)))
        children = item.find("CheatEntries")
        if children is not None:
            _read_entries(table, children, (*group, name), address or origin, depth + 1)


def _read_entry(item: ET.Element, name: str, kind: str, address: AddressExpression, group: tuple[str, ...]) -> Entry:
    if kind not in _TO_TYPE:
        raise ValueError(f"Unsupported type: {kind or 'none'}")
    signed = item.findtext("ShowAsSigned") != "0" and item.findtext("ShowAsHex") != "1"
    chosen = _TO_TYPE[kind][signed]
    length = 0
    if chosen in ("text", "bytes", "utf16"):
        if chosen == "text" and item.findtext("Unicode") == "1":
            chosen = "utf16"
        text = item.findtext("ByteLength" if chosen == "bytes" else "Length") or "0"
        length = int(text) if re.fullmatch(r"[0-9]{1,9}", text) else 0
        length = min(length * (2 if chosen == "utf16" else 1), MAX_LENGTH)
    return Entry(name, str(address), chosen, length, group=group)


def _read_address(item: ET.Element, origin: AddressExpression | None) -> AddressExpression:
    text = (item.findtext("Address") or "").strip()
    if len(text) > 500 or len(item.findall("Offsets/Offset")) > 32:
        raise ValueError("Unsupported address: too long")
    if text[0] in "+-":  # relative to the entry it is under
        if origin is None:
            raise ValueError(f"Address relative to nothing: {text}")
        shift = _number(text)
        if origin.offsets:
            address = AddressExpression(origin.module, origin.offset, (*origin.offsets[:-1], origin.offsets[-1] + shift))
        else:
            address = AddressExpression(origin.module, origin.offset + shift)
    else:
        # "name.so"+1F0, name.so+1F0 or 7F001234: always hexadecimal
        end = re.search(r"[+-]\s*[0-9A-Fa-f]{1,16}$", text)
        base, shift = (text[:end.start()].rstrip(), _number(end[0])) if end else (text, 0)
        quoted = len(base) > 2 and base[0] == base[-1] == '"'
        base = base[1:-1] if quoted else base
        # A "+" left over is a sum, except in names such as libstdc++.so.6
        if not base or re.search(r'["\[\]*]|(?<!\+)\+(?!\+)', base):
            raise ValueError(f"Unsupported address: {text[:100]}")
        if not quoted and re.fullmatch(r"(?:0x)?[0-9A-Fa-f]{1,16}", base):
            address = AddressExpression(None, int(base, 16) + shift)
        else:  # a module, or a symbol defined by a script: that one will simply not resolve
            address = AddressExpression(base, shift)
    # Cheat Engine lists the last offset first
    offsets = [_number(o.text or "0") for o in item.findall("Offsets/Offset")]
    return AddressExpression.parse(str(AddressExpression(address.module, address.offset, (*address.offsets, *reversed(offsets)))))


def _number(text: str) -> int:
    text = text.strip().replace(" ", "")
    if not re.fullmatch(r"[+-]?(?:0x)?[0-9A-Fa-f]{1,16}", text):
        raise ValueError(f"Unsupported offset: {text[:100]}")
    return int(text, 16)


def _read_structure(table: ImportedTable, item: ET.Element):
    name = item.get("Name", "")[:1000] or "structure"
    fields: list[Field] = []
    width = 8
    limit = min(10_000, MAX_FIELDS - sum(len(s.fields) for s in table.project.structures))
    try:
        for element in item.findall("Elements/Element"):
            kind = _TO_TYPE.get(element.get("Vartype", "").lower())
            if kind is None:
                continue
            if kind[0] == "pointer" and element.get("Bytesize") == "4":
                width = 4
            signed = element.get("DisplayMethod", "").lower() == "signed integer"
            offset, size = int(element.get("Offset", "")), int(element.get("Bytesize", "0"))
            for index in range(int(element.get("RLECount", "1"))):
                if len(fields) >= limit:
                    raise ValueError("Too many fields")
                fields.append(Field(offset + index * size, "bytes" if kind[0] == "utf16" else kind[signed],
                                    element.get("Description", "")[:1000],
                                    size if kind[0] in ("text", "utf16", "bytes") else 0))
        if not fields:
            raise ValueError("No usable field")
        table.project.structures.append(
            Structure(name, max(f.offset + f.size(width) for f in fields), fields, width))
    except ValueError as exc:
        table.skipped.append((f"Structure {name}", str(exc)))


# Export

def export_table(project: Project, path: str | os.PathLike):
    """Write a table that Cheat Engine can open. Signatures have no equivalent and are left out."""
    Path(path).write_bytes(format_table(project))


def _clean(text: str) -> str:
    """XML 1.0 cannot hold most control characters, not even escaped."""
    return re.sub(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "\ufffd", text)


def format_table(project: Project) -> bytes:
    if len(project.entries) > MAX_ENTRIES:
        raise ProjectError("Too many entries")
    root = ET.Element("CheatTable", CheatEngineTableVersion=str(TABLE_VERSION))
    groups: dict[tuple[str, ...], ET.Element] = {(): ET.SubElement(root, "CheatEntries")}
    numbers = iter(range(max((e.id for e in project.entries), default=0) + 1, 2 ** 31))

    def add(parent: ET.Element, number: int, name: str) -> ET.Element:
        item = ET.SubElement(parent, "CheatEntry")
        ET.SubElement(item, "ID").text = str(number)
        ET.SubElement(item, "Description").text = f'"{_clean(name)}"'
        return item

    def inside(group: tuple[str, ...]) -> ET.Element:
        if group not in groups:
            item = add(inside(group[:-1]), next(numbers), group[-1])
            ET.SubElement(item, "GroupHeader").text = "1"
            groups[group] = ET.SubElement(item, "CheatEntries")
        return groups[group]

    for entry in project.entries:
        item = add(inside(entry.group), entry.id, entry.name)
        if entry.type.startswith(("int", "uint")):
            ET.SubElement(item, "ShowAsSigned").text = "1" if entry.type.startswith("int") else "0"
        if entry.type == "pointer":
            ET.SubElement(item, "ShowAsHex").text = "1"
        ET.SubElement(item, "VariableType").text = _FROM_TYPE[entry.type]
        if entry.type in ("text", "utf16"):
            wide = entry.type == "utf16"
            ET.SubElement(item, "Length").text = str(entry.length // (2 if wide else 1))
            ET.SubElement(item, "Unicode").text = "1" if wide else "0"
            ET.SubElement(item, "CodePage").text = "0"
            ET.SubElement(item, "ZeroTerminate").text = "1"
        elif entry.type == "bytes":
            ET.SubElement(item, "ByteLength").text = str(entry.length)
        expression = entry.expression
        base = f"{expression.offset:X}" if expression.module is None else \
            f'"{_clean(expression.module)}"{"-" if expression.offset < 0 else "+"}{abs(expression.offset):X}'
        ET.SubElement(item, "Address").text = base
        if expression.offsets:
            offsets = ET.SubElement(item, "Offsets")
            for offset in reversed(expression.offsets):
                ET.SubElement(offsets, "Offset").text = f"{'-' if offset < 0 else ''}{abs(offset):X}"
    if project.structures:
        structures = ET.SubElement(root, "Structures")
        for structure in project.structures:
            item = ET.SubElement(structures, "Structure", Name=_clean(structure.name))
            elements = ET.SubElement(item, "Elements")
            for part in structure.fields:
                kind = "Pointer" if part.type == "pointer" else _FROM_TYPE[part.type]
                ET.SubElement(elements, "Element", Offset=str(part.offset), Vartype=kind,
                              Bytesize=str(part.size(structure.pointer_size)), OffsetHex=f"{part.offset:08X}",
                              Description=_clean(part.name),
                              DisplayMethod="signed integer" if part.type.startswith("int") else "unsigned integer")
    if project.notes:
        ET.SubElement(root, "Comments").text = _clean(project.notes)
    ET.indent(root)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True) + b"\n"
