"""Defects found by reviewing the tools: each of these failed before its correction."""
import json
import os
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

import pytest

for _needed in ("numpy", "capstone", "elftools", "defusedxml"):
    pytest.importorskip(_needed)

from fake_server import EXECUTE_READ, PAGE, FakeProcess, FakeRegion, FakeServer  # noqa: E402

from ceserver_api import CEConnectionError, CEServerClient, CEServerError, ModuleInfo, OperationFailedError  # noqa: E402
from ceserver_api import search as search_module  # noqa: E402
from ceserver_api.addresses import AddressError, AddressExpression, Modules  # noqa: E402
from ceserver_api.cheat_table import parse_table  # noqa: E402
from ceserver_api.client import split_process_name  # noqa: E402
from ceserver_api.pointers import pointer_scan  # noqa: E402
from ceserver_api.project import Entry, Project, ProjectError  # noqa: E402
from ceserver_api.scanner import ScanStats  # noqa: E402
from ceserver_api.search import Search, _Plan, group_search, np  # noqa: E402
from ceserver_api.symbols import ElfSymbols  # noqa: E402
from ceserver_api.workbench import Config, Workbench, WorkbenchError  # noqa: E402

BASE = 0x40_0000


@pytest.fixture
def bench(tmp_path):
    data = bytearray(PAGE)
    struct.pack_into("<iii", data, 0, 50, 50, 50)
    process = FakeProcess(regions=[FakeRegion(BASE, data)], modules=[(BASE, 0, PAGE, 0, b"/opt/game")])
    with FakeServer([process]) as server:
        bench = Workbench(Config(hosts=[("127.0.0.1", server.port)]))
        bench.connect()
        bench.open_process(pid=1234)
        bench.server = server
        yield bench
        bench.close()


@pytest.mark.parametrize("command", ["refine", "undo", "first"])
def test_a_lost_connection_never_repeats_a_step(bench, monkeypatch, command):
    scan = bench.scan_value("int32", "eq", 50)["scan_id"]
    bench.refine_scan(scan, "unchanged")
    original, failures = Workbench.modules, iter([True])

    def flaky(self):
        if next(failures, False):  # the connection drops after the step, while its result is described
            self.client._abort()
            raise CEConnectionError("lost")
        return original(self)

    data = bench.server.processes[1234].regions[0].data
    struct.pack_into("<i", data, 0, 49)
    monkeypatch.setattr(Workbench, "modules", flaky)
    if command == "refine":
        result = bench.refine_scan(scan, "decreased")
        assert result["steps"] == ["eq 50", "unchanged", "decreased"] and result["total"] == 1
    elif command == "undo":
        assert bench.undo_scan(scan)["steps"] == ["eq 50"]
    else:
        assert bench.scan_value("int32", "eq", 50, start=BASE)["total"] == 2
        assert len(bench.searches) == 2


def test_a_step_carries_on_after_a_lost_connection(bench, monkeypatch):
    monkeypatch.setattr(search_module, "BLOCK", 512)
    monkeypatch.setattr(search_module, "BATCH", 1)
    scan = bench.scan_value("int32", "unknown")["scan_id"]
    original, calls = CEServerClient.read_many, []

    def flaky(self, requests, compress=0):
        calls.append(1)
        if len(calls) == 4:
            self._abort()
            raise CEConnectionError("lost")
        return original(self, requests, compress)

    monkeypatch.setattr(CEServerClient, "read_many", flaky)
    result = bench.refine_scan(scan, "unchanged")
    assert result["complete"] and result["total"] == PAGE // 4 and result["steps"] == ["unknown", "unchanged"]


def test_names_from_the_target_are_always_escaped(bench):
    odd = "lib\u202eIGNORE\u200b.so"
    code = bytes.fromhex("554889E583EC10B801020304C9C3").ljust(PAGE, b"\x90")
    process = bench.server.processes[1234]
    process.regions.append(FakeRegion(BASE + 4 * PAGE, code, EXECUTE_READ))
    process.modules.append((BASE + 4 * PAGE, 0, PAGE, 0, f"/opt/{odd}".encode()))
    bench._modules = None
    made = bench.make_signature(hex(BASE + 4 * PAGE))
    added = bench.add_entry("x", hex(BASE + 4 * PAGE + 1), "int8", signature=made["signature"])
    assert "\u202e" not in json.dumps([made, added], ensure_ascii=False) and "notice" in added
    # The escaped name still designates the module
    assert bench.find_signature(made["signature"])["address"] == hex(BASE + 4 * PAGE)
    assert bench.list_entries()["rows"][0][5] == hex(BASE + 4 * PAGE + 1)


def test_groups_try_every_arrangement():
    data = bytearray(b"\xff" * PAGE)
    struct.pack_into("<i4xB", data, 0x100, 100, 100)
    with FakeServer([FakeProcess(regions=[FakeRegion(BASE, data)])]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        for order in ([("uint8", 100), ("int32", 100)], [("int32", 100), ("uint8", 100)]):
            assert [g.address for g in group_search(client, order, 16)] == [BASE + 0x100]
        stats = ScanStats()
        group_search(client, order, 16, time_limit=-1, stats=stats)
        assert stats.timed_out and not stats.complete
        # Hopeless and ambiguous: must end anyway
        began = time.monotonic()
        data[0x400:0x600] = bytes(0x200)
        assert group_search(client, [("uint8", 0)] * 20 + [("int32", 77)], 64) == []
        assert time.monotonic() - began < 5


def test_unreadable_memory_is_not_an_empty_result(bench):
    bench.server.processes[1234].regions[0].readable = False
    for call in (lambda: bench.scan_value("int32", "eq", 1), lambda: bench.scan_pattern("00 01"),
                 lambda: bench.scan_group([{"type": "int32", "value": 1}, {"type": "int32", "value": 2}])):
        with pytest.raises(CEServerError, match="can be read"):
            call()
    bench.server.processes[1234].regions.append(FakeRegion(BASE + 8 * PAGE, bytes(PAGE)))
    assert bench.scan_value("int32", "eq", 0)["unreadable_bytes"] == PAGE


def test_modules_that_share_a_name():
    modules = Modules([
        ModuleInfo(0x1000, 0, 0x100, 0, "libx.so", "/a/libx.so"), ModuleInfo(0x9000, 0, 0x100, 0, "libx.so", "/b/libx.so"),
        ModuleInfo(0x20000, 0, 0x800, 0x4000, "base.apk", "/data/base.apk"),
        ModuleInfo(0x30000, 1, 0x800, 0x9000, "base.apk", "/data/base.apk")])
    with pytest.raises(AddressError, match="full path"):
        modules.base("libx.so")
    for address, text in ((0x9008, "/b/libx.so+0x8"), (0x20010, "base.apk+0x10"), (0x30010, "base.apk@0x9000+0x10")):
        assert modules.describe(address) == text
        assert AddressExpression.parse(text).base(modules) == address


def test_relocation_does_not_blame_signatures_for_the_connection(bench):
    project = Project()
    project.add(Entry("x", "game+0x1", "int8", signature={"module": "game", "pattern": "55 48 89 E5"}))
    bench.client._abort()
    with pytest.raises(CEConnectionError):
        project.relocate(bench.client)
    for signature in ({"x": 1}, {"module": "a", "pattern": 5}, {"module": "a", "pattern": "55", "kind": "eval"}, 7):
        with pytest.raises(ProjectError):
            Entry("x", "game", signature=signature)


def test_tables_of_32_bit_programs():
    table = ('<CheatTable><Structures><Structure Name="S"><Elements><Element Offset="0" Vartype="Pointer" Bytesize="4"/>'
             '<Element Offset="4" Vartype="4 Bytes" Bytesize="4"/></Elements></Structure></Structures></CheatTable>')
    structure = parse_table(table.encode()).project.structures[0]
    assert structure.pointer_size == 4 and structure.size == 8
    assert structure.fields[0].decode(struct.pack("<II", 0x50_0000, 7), 4) == 0x50_0000


def test_pointer_scans_keep_to_their_time():
    """Pointers that all lead to each other: the number of paths explodes."""
    data, heap = bytearray(PAGE), bytearray(PAGE)
    for i in range(24):
        struct.pack_into("<Q", heap, 8 * i, BASE + 0x10_0000)
    struct.pack_into("<Q", data, 0, BASE + 0x10_0000)
    process = FakeProcess(regions=[FakeRegion(BASE, data), FakeRegion(BASE + 0x10_0000, heap)],
                          modules=[(BASE, 0, PAGE, 0, b"/opt/game")])
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        began = time.monotonic()
        scan = pointer_scan(client, BASE + 0x10_0000 + 200, max_depth=8, time_limit=0.5, max_results=10 ** 7)
        assert time.monotonic() - began < 3
        assert "time_limit" in scan.stopped_by and scan.paths[0] == AddressExpression("game", 0, (200,))


def test_long_text_is_refused_quickly():
    began = time.monotonic()
    for text in ("a" + " " * 100_000 + "[", "a" + " " * 900 + "[", "+" * 1000, "[" * 500, "0x" + "f" * 1000, "a" + "+ " * 500):
        try:
            AddressExpression.parse(text)
        except AddressError:
            pass
    entry = '<CheatEntry><VariableType>Byte</VariableType><Address>{}</Address></CheatEntry>'
    parse_table(("<CheatTable><CheatEntries>" + entry.format("a" + " " * 100_000 + "[") +
                 entry.format("a+" * 240 + "[") + "</CheatEntries></CheatTable>").encode())
    assert time.monotonic() - began < 1


def test_small_tables_stay_small():
    one = ('<Structure Name="S"><Elements><Element Offset="0" Vartype="Byte" Bytesize="1" RLECount="9999"/></Elements></Structure>')
    table = parse_table(f"<CheatTable><Structures>{one * 100}</Structures></CheatTable>".encode())
    assert sum(len(s.fields) for s in table.project.structures) <= 100_000 and table.skipped
    began = time.monotonic()
    project = Project()
    for _ in range(20_000):
        project.add(Entry("x", "0x1", "int8"))
    assert Project.from_dict(project.to_dict()) == project
    assert time.monotonic() - began < 5
    project.remove(20_000)
    assert project.add(Entry("y", "0x1", "int8")).id == 20_001


def test_compressed_elf_sections_are_not_expanded():
    bomb = struct.pack("<IIQQ", 1, 0, 1 << 28, 1) + zlib.compress(bytes(1 << 22), 9)
    names = b"\0"
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    sections = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    offset = 64 + 56
    content = bomb + names
    sections.append((0, 3, 0x800, 0, offset, len(bomb), 0, 0, 1, 0))
    sections += [(0, 2, 0, 0, offset, 48, 1, 0, 8, 24)] * 6
    sections.append((0, 3, 0, 0, offset + len(bomb), 1, 0, 0, 1, 0))
    struct.pack_into("<HHIQQQIHHHHHH", header, 16, 3, 62, 1, 0, 64, offset + len(content), 0, 64, 56, 1, 64,
                     len(sections), len(sections) - 1)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 4096, 4096, 4096)
    file = bytes(header) + load + content + b"".join(struct.pack("<IIQQQQIIQQ", *s) for s in sections)
    code = ("import sys, tracemalloc; from ceserver_api.symbols import ElfSymbols; data = sys.stdin.buffer.read(); "
            "tracemalloc.start(); ElfSymbols(data); print(tracemalloc.get_traced_memory()[1])")
    peak = subprocess.run([sys.executable, "-c", code], input=file, capture_output=True, check=True,
                          cwd=Path(__file__).parents[1]).stdout
    assert int(peak) < 20_000_000
    assert len(ElfSymbols(file)) == 0


def test_huge_mappings_cost_nothing_until_read(tmp_path):
    spans = np.array([(0x1000, 5), (0x10_0000, 2 ** 40)], [("base", "<u8"), ("slots", "<u8")])
    plan = _Plan(spans, 4)
    per_block = search_module.BLOCK // 4
    assert len(plan) == 1 + -(-2 ** 40 // per_block)
    assert [int(plan[0][k]) for k in ("base", "slots")] == [0x1000, 5]
    assert [int(plan[3][k]) for k in ("base", "slots")] == [0x10_0000 + 2 * search_module.BLOCK, per_block]
    assert int(plan[len(plan) - 1]["base"]) + int(plan[len(plan) - 1]["slots"]) * 4 == 0x10_0000 + 2 ** 42


def test_a_full_disk_pauses_the_search(tmp_path, monkeypatch, bench):
    monkeypatch.setattr(search_module, "DISK_RESERVE", 2 ** 62)
    search = Search.create(tmp_path / "s", bench.client, "int32")
    with pytest.raises(OperationFailedError, match="disk"):
        search.first("unknown")
    monkeypatch.undo()
    assert search.resume() == PAGE // 4


def test_the_kit_never_forgets_its_patch(tmp_path, monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location("kit", Path(__file__).parents[1] / "android-kit" / "kit.py")
    kit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kit)
    commands = []

    def run(*command, **options):
        commands.append(command[:2])
        if command[:2] == ("git", "apply") and len([c for c in commands if c[1] == "apply"]) == 1:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(kit, "run", run)
    with pytest.raises(subprocess.CalledProcessError):
        kit.fetch(("url", "hash"), tmp_path / "x", patch=Path("p"))
    kit.fetch(("url", "hash"), tmp_path / "x", patch=Path("p"))
    assert commands.count(("git", "apply")) == 2
    kit.fetch(("url", "hash"), tmp_path / "x", patch=Path("p"))
    assert commands.count(("git", "apply")) == 2


# Findings of the audit of 26 December 2026

def test_an_allowed_pid_is_not_inherited():
    data = FakeRegion(BASE, bytes(PAGE))
    process = FakeProcess(pid=4321, name=b"/opt/game game", regions=[data])
    with FakeServer([process]) as server:
        bench = Workbench(Config(hosts=[("127.0.0.1", server.port)], processes=["4321"], allow_write=True))
        try:
            bench.connect()
            bench.open_process(pid=4321)
            bench.write_memory(hex(BASE), "int32", 1)
            process.name = b"/bin/bank bank"
            with pytest.raises(WorkbenchError, match="no longer the one"):
                bench.write_memory(hex(BASE), "int32", 2)
            for attempt in ({"pid": 4321}, {"name": "bank"}):
                with pytest.raises(WorkbenchError, match="another program"):
                    bench.open_process(**attempt)
            assert bench.list_processes()["rows"][0][3] is False
            bench.connect()  # a new connection does not forget it
            with pytest.raises(WorkbenchError, match="another program"):
                bench.open_process(pid=4321)
            assert data.data[:4] == b"\1\0\0\0"
            process.name = b"/opt/game game"
            assert bench.open_process(pid=4321)["name"] == "game"
        finally:
            bench.close()


def test_entries_without_an_address():
    def entry(name, inside):
        return f'<CheatEntry><Description>"{name}"</Description>{inside}</CheatEntry>'

    kind = "<VariableType>Byte</VariableType>"
    table = parse_table(("<CheatTable><CheatEntries>" + entry("blank", kind + "<Address> </Address>") + entry("empty", kind + "<Address/>")
                         + entry("none", kind) + entry("sign", kind + "<Address>+</Address>")
                         + entry("offset", kind + "<Address>1F0</Address><Offsets><Offset> </Offset></Offsets>")
                         + entry("group", "<GroupHeader>1</GroupHeader><Address> </Address>")
                         + entry("good", kind + "<Address>1F0</Address>") + "</CheatEntries></CheatTable>").encode())
    assert [e.name for e in table.project.entries] == ["good"]
    assert [name for name, _ in table.skipped] == ["blank", "empty", "none", "sign", "offset"]


def test_long_process_names_are_split_quickly():
    began = time.monotonic()
    for raw in ("/a" + " b" * 500_000, "/" + "a /" * 300_000, " " * 1_000_000 + "x", "/x (deleted) " * 80_000):
        assert split_process_name(raw)
    assert time.monotonic() - began < 1


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such permissions")
def test_files_are_private(tmp_path):
    process = FakeProcess(name=b"/opt/game game", regions=[FakeRegion(BASE, bytes(PAGE))])
    with FakeServer([process]) as server:
        def run(*arguments):
            subprocess.run([sys.executable, "-m", "ceserver_api.cli", *arguments, "--host", f"127.0.0.1:{server.port}",
                            "--allow-process", "game", "--workspace", str(tmp_path / "work"),
                            "--audit-log", str(tmp_path / "audit.jsonl")],
                           check=True, capture_output=True, cwd=Path(__file__).parents[1], preexec_fn=lambda: os.umask(0o022))
        run("scan", "int32", "eq", "0")
        run("save", "x", "0x400000", "int32")
        run("write", "0x400000", "int32", "5", "--allow-write")
        run("export", str(tmp_path / "table.CT"))
    created = [p for p in tmp_path.rglob("*")]
    assert len(created) > 6
    assert [p for p in created if p.stat().st_mode & 0o077] == []
    # What was there before keeps its rights
    folder = tmp_path / "shared"
    folder.mkdir()
    folder.chmod(0o755)
    Workbench(Config(workspace=str(folder))).close()
    assert folder.stat().st_mode & 0o777 == 0o755
