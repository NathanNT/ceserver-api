import json
import struct

import pytest

pytest.importorskip("defusedxml")

from fake_server import PAGE, FakeProcess, FakeRegion, FakeServer  # noqa: E402

from ceserver_api import CEServerClient  # noqa: E402
from ceserver_api.cheat_table import export_table, format_table, import_table, parse_table  # noqa: E402
from ceserver_api.project import Entry, Project, ProjectError  # noqa: E402
from ceserver_api.structures import Field, Structure  # noqa: E402

MODULE, HEAP = 0x40_0000, 0x90_0000


def sample():
    project = Project("Quest", "game", "Found on version 1.\nCheck again after updates.")
    for entry in (
            Entry("Health", "[[game+0x10]+0x8]+0x4", "int32", notes="goes down when hurt", group=("Player",)),
            Entry("Name", "[game+0x10]+0x20", "text", 24, group=("Player", "Identity")),
            Entry("Speed", "game+0x40", "float"), Entry("Flags", "0x900100", "bytes", 4),
            Entry("Gold", "[game-0x8]-0x10", "uint32", signature={"module": "game", "pattern": "55 ?? 89"}),
            Entry("Back", "game+0x10", "pointer"), Entry("Titre é中", "game+0x50", "utf16", 16)):
        project.add(entry)
    project.structures.append(Structure("Stats", 32, [Field(0, "int32", "health"), Field(8, "double", "xp"),
                                                      Field(16, "text", "name", 16)]))
    return project


def test_save_and_load(tmp_path):
    project = sample()
    project.save(tmp_path / "p.json")
    assert Project.load(tmp_path / "p.json") == project
    assert [e.id for e in project.entries] == list(range(1, 8))
    project.update(3, name="Running speed", address="game + 0x44")
    assert project.get(3).address == "game+0x44"
    with pytest.raises(ValueError):
        project.update(3, type="code")
    assert project.get(3).type == "float"
    project.remove(3)
    with pytest.raises(ProjectError):
        project.get(3)


@pytest.mark.parametrize("damage", [
    lambda d: d.update(format=9), lambda d: d.pop("entries"), lambda d: d["entries"].append(5),
    lambda d: d["entries"].append({"name": "x", "address": "[game"}), lambda d: d["entries"][0].update(name=5),
    lambda d: d["entries"].append({"name": "x", "address": "0x1", "type": "bytes", "length": 10 ** 9}),
    lambda d: d["entries"][0].update(signature="exec"), lambda d: d["structures"][0].update(size=-1)])
def test_damaged_projects(tmp_path, damage):
    data = sample().to_dict()
    damage(data)
    (tmp_path / "p.json").write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ProjectError):
        Project.load(tmp_path / "p.json")


def test_not_a_project(tmp_path):
    for content in (b"", b"[" * 100_000, b"\xff\xfe", b"null", b"[]"):
        (tmp_path / "p.json").write_bytes(content)
        with pytest.raises(ProjectError):
            Project.load(tmp_path / "p.json")


def test_live_values():
    data, heap = bytearray(PAGE), bytearray(PAGE)
    struct.pack_into("<Q", data, 0x10, HEAP)
    struct.pack_into("<f", data, 0x40, 4.5)
    data[0x50:0x56] = "Zoé".encode("utf-16-le")
    struct.pack_into("<Q", heap, 8, HEAP + 0x200)
    struct.pack_into("<i", heap, 0x204, -7)
    heap[0x20:0x26] = b"Alinor"
    heap[0x100:0x104] = b"\1\2\3\4"
    process = FakeProcess(regions=[FakeRegion(MODULE, data), FakeRegion(HEAP, heap)],
                          modules=[(MODULE, 0, PAGE, 0, b"/opt/game")])
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        project = sample()
        values = {v.entry.name: (v.address, v.value) for v in project.read(client)}
        assert values == {"Health": (HEAP + 0x204, -7), "Name": (HEAP + 0x20, "Alinor"), "Speed": (MODULE + 0x40, 4.5),
                          "Flags": (HEAP + 0x100, b"\1\2\3\4"), "Gold": (None, None),
                          "Back": (MODULE + 0x10, HEAP), "Titre é中": (MODULE + 0x50, "Zoé")}
        assert project.read(client, []) == []


# Cheat Engine tables

def test_tables_there_and_back(tmp_path):
    project = sample()
    export_table(project, tmp_path / "Quest.CT")
    text = (tmp_path / "Quest.CT").read_text(encoding="utf-8")
    # Last offset first, in hexadecimal without a prefix, as Cheat Engine writes them
    assert text.index("<Offset>4</Offset>") < text.index("<Offset>8</Offset>")
    assert '<Address>"game"+10</Address>' in text and "<Offset>-10</Offset>" in text
    table = import_table(tmp_path / "Quest.CT")
    assert table.skipped == [] and table.scripts == []
    before = {e.name: (e.address, e.type, e.length, e.group) for e in project.entries}
    before["Back"] = ("game+0x10", "uint64", 0, ())  # Cheat Engine shows a pointer as 8 bytes in hexadecimal
    assert {e.name: (e.address, e.type, e.length, e.group) for e in table.project.entries} == before
    assert table.project.structures == project.structures and table.project.notes == project.notes


# Laid out as Cheat Engine 7 writes it
TABLE = """<?xml version="1.0" encoding="utf-8"?>
<CheatTable CheatEngineTableVersion="45">
  <CheatEntries>
    <CheatEntry><ID>0</ID><Description>"Stats"</Description><Options moHideChildren="1"/>
      <LastState Value="" RealAddress="00000000"/><GroupHeader>1</GroupHeader>
      <CheatEntries>
        <CheatEntry><ID>1</ID><Description>"HP"</Description><LastState Value="100" RealAddress="7F0012340010"/>
          <VariableType>4 Bytes</VariableType><Address>"libgame.so"+1F0</Address>
          <Offsets><Offset>10</Offset><Offset>28</Offset></Offsets>
          <CheatEntries>
            <CheatEntry><ID>2</ID><Description>"Max HP"</Description><ShowAsSigned>0</ShowAsSigned>
              <VariableType>4 Bytes</VariableType><Address>+4</Address></CheatEntry>
          </CheatEntries></CheatEntry>
        <CheatEntry><ID>3</ID><Description>"God mode"</Description><VariableType>Auto Assembler Script</VariableType>
          <AssemblerScript>[ENABLE]
alloc(code,1000)
{$lua} os.execute("calc") {$asm}</AssemblerScript></CheatEntry>
      </CheatEntries></CheatEntry>
    <CheatEntry><ID>4</ID><Description>"Plain"</Description><VariableType>Float</VariableType><Address>7F0012340020</Address></CheatEntry>
    <CheatEntry><ID>5</ID><Description>"Bits"</Description><VariableType>Binary</VariableType><Address>7F00</Address></CheatEntry>
    <CheatEntry><ID>6</ID><Description>"Lost"</Description><VariableType>Byte</VariableType><Address>+8</Address></CheatEntry>
    <CheatEntry><ID>7</ID><Description>"Maths"</Description><VariableType>Byte</VariableType><Address>[[a+4]+8]*2</Address></CheatEntry>
    <CheatEntry><ID>8</ID><Description>"Wide"</Description><VariableType>String</VariableType><Length>10</Length>
      <Unicode>1</Unicode><Address>libstdc++.so.6+1f</Address></CheatEntry>
  </CheatEntries>
  <Structures><Structure Name="S" RLECompression="1"><Elements>
    <Element Offset="0" Vartype="4 Bytes" Bytesize="4" RLECount="3" Description="v" DisplayMethod="signed integer"/>
    <Element Offset="16" Vartype="Pointer" Bytesize="8" DisplayMethod="unsigned integer"/></Elements></Structure></Structures>
  <LuaScript>os.execute("calc")</LuaScript>
</CheatTable>"""


def test_a_table_from_cheat_engine():
    table = parse_table(TABLE.encode())
    assert [(e.name, e.address, e.type, e.group) for e in table.project.entries] == [
        ("HP", "[[libgame.so+0x1f0]+0x28]+0x10", "int32", ("Stats",)),
        ("Max HP", "[[libgame.so+0x1f0]+0x28]+0x14", "uint32", ("Stats", "HP")),
        ("Plain", "0x7f0012340020", "float", ()), ("Wide", "libstdc++.so.6+0x1f", "utf16", ())]
    assert table.project.entries[3].length == 20
    assert table.scripts == ["Lua script of the table", "God mode"]
    assert [name for name, _ in table.skipped] == ["Bits", "Lost", "Maths"]
    assert [(f.offset, f.type) for f in table.project.structures[0].fields] == [
        (0, "int32"), (4, "int32"), (8, "int32"), (16, "pointer")]
    # Nothing of the scripts is left anywhere
    assert "os.execute" not in json.dumps(table.project.to_dict()) + format_table(table.project).decode()


def test_hostile_tables(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("secret")
    bomb = '<!DOCTYPE x [<!ENTITY a "aaaaaaaaaa">' + "".join(
        f'<!ENTITY {chr(98 + i)} "{f"&{chr(97 + i)};" * 10}">' for i in range(9)) + "]>"
    external = f'<!DOCTYPE x [<!ENTITY f SYSTEM "{secret.as_uri()}">]>'
    for start, entity in ((bomb, "&j;"), (external, "&f;"), ('<!DOCTYPE x SYSTEM "http://127.0.0.1:1/x.dtd">', "")):
        with pytest.raises(ProjectError, match="Refused"):
            parse_table(f"{start}<CheatTable><Comments>{entity}</Comments></CheatTable>".encode())
    deep = "<CheatEntry><CheatEntries>" * 200 + "</CheatEntries></CheatEntry>" * 200
    with pytest.raises(ProjectError, match="deeply"):
        parse_table(f"<CheatTable><CheatEntries>{deep}</CheatEntries></CheatTable>".encode())
    many = ('<CheatTable><Structures><Structure Name="S"><Elements><Element Offset="0" Vartype="Byte" Bytesize="1" '
            'RLECount="999999999"/></Elements></Structure></Structures></CheatTable>')
    assert parse_table(many.encode()).skipped == [("Structure S", "Too many fields")]
    for content in (b"", b"<html/>", b"<CheatTable>", b"\0" * 50, b"<?xml version='1.0' encoding='nope'?><CheatTable/>"):
        with pytest.raises(ProjectError):
            parse_table(content)


def test_names_that_xml_cannot_hold():
    project = Project()
    project.add(Entry('a\x01"<b>\ud800', "0x1", "int8"))
    assert parse_table(format_table(project)).project.entries[0].name == 'a\ufffd"<b>\ufffd'
