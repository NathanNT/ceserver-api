"""The ``ceserver`` command."""
import io
import json
import os
import shutil
import struct
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

for _needed in ("numpy", "capstone", "elftools", "defusedxml"):
    pytest.importorskip(_needed)

from fake_server import EXECUTE_READ, PAGE, FakeProcess, FakeRegion, FakeServer  # noqa: E402

from ceserver_api import CEServerClient  # noqa: E402
from ceserver_api.cli import COMMANDS, main, show  # noqa: E402
from ceserver_api.search import Search  # noqa: E402

BASE = 0x40_0000
CODE = bytes.fromhex("554889E583EC10B801020304C9C3")


@pytest.fixture
def game():
    data = bytearray(PAGE)
    struct.pack_into("<iif", data, 0x100, 180, 180, 4.5)
    struct.pack_into("<Q", data, 0x200, BASE + PAGE + 0xF0)
    data[0x300:0x310] = b"Alinor\x1b[2J\0".ljust(16, b"\0")
    regions = [FakeRegion(BASE, CODE.ljust(PAGE, b"\x90"), EXECUTE_READ), FakeRegion(BASE + PAGE, data)]
    processes = [FakeProcess(regions=regions, modules=[(BASE, 0, 2 * PAGE, 0, b"/opt/game")]),
                 FakeProcess(pid=7, name=b"/bin/other other")]
    with FakeServer(processes) as server:
        yield server


@pytest.fixture
def ceserver(game, capsys, tmp_path):
    def run(*arguments, process="game", code=0, workspace=True):
        command = [arguments[0], "--host", f"127.0.0.1:{game.port}", *(["-p", process] if process else []),
                   *(["--workspace", str(tmp_path / "work")] if workspace else []), *arguments[1:]]
        try:
            found = main(command)
        except SystemExit as exit:
            found = exit.code
        output = capsys.readouterr()
        assert found == code, output
        return json.loads(output.out) if "--json" in arguments else output.out if code == 0 else output.err
    return run


def test_looking_around(ceserver):
    text = ceserver("processes", process=None)
    assert text.splitlines()[1].split() == ["pid", "name", "path"] and "/opt" not in text
    assert ceserver("processes", "oth", "--json", process=None)["rows"] == [[7, "other", "/bin/other"]]
    assert ceserver("modules", process="1234").splitlines()[-1].split() == ["game", hex(BASE), "8192", "/opt/game"]
    assert ceserver("regions", "--writable", "--json")["rows"] == [[hex(BASE + PAGE), PAGE, "rw-", False, "game+0x1000"]]
    assert ceserver("regions", "-n", "1").endswith("(1 more)\n")
    assert "sub esp, 0x10" in ceserver("disassemble", "game", "-n", "3")


def test_reading(ceserver):
    assert ceserver("read", "game+0x1100", "int32", "-n", "2") == f"address: {hex(BASE + PAGE + 0x100)}\ntype: int32\n180\n180\n"
    assert ceserver("read", "[game+0x1200]+0x10", "int32", "--json")["values"] == [180]
    dump = ceserver("read", "game", "-n", "20").splitlines()
    assert dump[-2] == f"{BASE:#x}  55 48 89 e5 83 ec 10 b8 01 02 03 04 c9 c3 90 90  UH.............."
    assert dump[-1].split() == [hex(BASE + 16), "90", "90", "90", "90", "...."]
    text = ceserver("read", "game+0x1300", "utf8")
    assert "Alinor\\x1b[2J" in text and "\x1b" not in text  # must not drive the terminal


def test_a_search_over_several_commands(ceserver, game):
    first = ceserver("scan", "int32", "unknown", "--json")
    scan = first["scan_id"]
    struct.pack_into("<i", game.processes[1234].regions[1].data, 0x100, 173)
    assert "173" in ceserver("refine", scan, "decreased")
    assert ceserver("scans").splitlines()[-1].split() == [scan, "int32", "2", "1", "yes"]
    assert ceserver("undo", scan, "--json")["total"] == PAGE // 4
    assert ceserver("refine", scan, "decreased_by", "7", "--json")["rows"][0][1] == 173
    assert ceserver("results", scan, "--json")["steps"] == ["unknown", "decreased_by 7"]
    assert "Unknown scan" in ceserver("refine", "scan-99", "changed", code=1)
    ceserver("scan", "int32", "lt", "-5")  # a negative number is not an option


def test_a_scan_out_of_time_can_be_resumed(ceserver, monkeypatch):
    monkeypatch.setattr("ceserver_api.search.BLOCK", 1024)
    monkeypatch.setattr("ceserver_api.search.BATCH", 1)
    text = ceserver("scan", "int32", "eq", "180", "--scan-seconds", "1e-9", code=3)
    assert "ceserver resume scan-1" in text
    assert "'resume'" in ceserver("refine", "scan-1", "changed", code=1)  # and not the name of an MCP tool
    scan = "scan-1"
    assert ceserver("scans").splitlines()[-1].split()[-1] == "no"
    result = ceserver("resume", scan, "--json")
    assert result["complete"] and result["total"] == 2


def test_an_interrupted_scan_can_be_resumed(ceserver, monkeypatch):
    original = Search._filter

    def interrupt(self, *arguments):
        raise KeyboardInterrupt

    monkeypatch.setattr(Search, "_filter", interrupt)
    assert "Interrupted" in ceserver("scan", "int32", "eq", "180", code=130)
    monkeypatch.setattr(Search, "_filter", original)
    assert ceserver("resume", "scan-1", "--json")["total"] == 2


def test_stable_addresses(ceserver, tmp_path, monkeypatch):
    assert "game+0x1100" in ceserver("pointers", "health", "game+0x1100")
    assert "checked: 1" in ceserver("pointers", "health", "game+0x1100", "--check")
    made = json.dumps(ceserver("sign", "game", "--json"))
    for encoding in ("utf-8", "utf-8-sig", "utf-16"):  # as different shells write a redirected output
        (tmp_path / "sign.json").write_text(made, encoding=encoding)
        assert ceserver("find", str(tmp_path / "sign.json"), "--json")["address"] == hex(BASE)
    monkeypatch.setattr("sys.stdin", io.StringIO(made))
    assert ceserver("find", "-", "--json")["module"] == "game"
    ceserver("save", "start", "game", "int8", "--signature", str(tmp_path / "sign.json"))
    assert ceserver("relocate", "--json")["rows"] == []
    assert ceserver("pattern", "55 48 ?? E5", "--json")["rows"] == [[hex(BASE), "game"]]


def test_saved_work_and_tables(ceserver, tmp_path):
    ceserver("save", "Health", "game+0x1100", "int32", "--group", "Player", "--notes", "seen", process=None)
    assert ceserver("entries").splitlines()[-1].split() == [
        "1", "Player", "Health", "game+0x1100", "int32", hex(BASE + PAGE + 0x100), "180", "seen"]
    assert ceserver("entries", "--json", process=None)["rows"][0][5:7] == [None, None]
    table = tmp_path / "game.CT"
    ceserver("export", str(table), process=None)
    assert "already exists" in ceserver("export", str(table), process=None, code=1)
    assert ceserver("import", str(table), "--json", process=None)["entries"] == 1
    ceserver("remove", "2", process=None)
    assert ceserver("entries", "--json")["total"] == 1
    table.write_text("<!DOCTYPE x []><CheatTable/>")
    assert "Refused" in ceserver("import", str(table), process=None, code=1)
    guess = ceserver("structure", "game+0x1100", "--size", "12", "--save", "stats", "--json")
    assert [row[1] for row in guess["rows"]] == ["int32", "int32", "float"]
    assert "4.5" in ceserver("structure", "game+0x1100", "--use", "stats")


def test_nothing_changes_without_permission(ceserver, game):
    assert "--allow-write" in ceserver("write", "game+0x1100", "int32", "5", code=1)
    ceserver("write", "game+0x1100", "int32", "5", "--allow-write", code=2)  # without a list of processes
    assert "not in the --allow-process list" in ceserver(
        "write", "game+0x1100", "int32", "5", "--allow-write", "--allow-process", "other", code=1)
    assert "--allow-debug" in ceserver("trace", "game", "execute", code=1)
    assert not {10, 11, 15} & set(game.commands)
    allowed = ("--allow-write", "--allow-process", "game")
    # With one allowed process, there is no need to name it again
    assert "previous_hex: b4 00 00 00" in ceserver("write", "game+0x1100", "int32", "5", *allowed, process=None)
    assert ceserver("read", "game+0x1100", "int32", "--json")["values"] == [5]


def test_exit_codes(ceserver, game):
    assert "which process" in ceserver("modules", process=None, code=2)
    assert "--workspace" in ceserver("refine", "scan-1", "changed", workspace=False, code=2)
    assert "No such process" in ceserver("modules", process="gam", code=1)
    assert "cannot be read" in ceserver("read", "0x10", "int32", code=1)
    ceserver("read", "game", "int128", code=2)
    ceserver("find", "missing.json", code=1)
    game.__exit__()
    assert "ceserver:" in ceserver("modules", code=4)


def test_every_command_has_help():
    for name in COMMANDS:
        with pytest.raises(SystemExit) as exit:
            main([name, "--help"])
        assert exit.value.code == 0


def test_as_a_program(game):
    result = subprocess.run([sys.executable, "-m", "ceserver_api.cli", "processes", "--json", "--host",
                             f"127.0.0.1:{game.port}"], capture_output=True, text=True, cwd=Path(__file__).parents[1])
    assert result.returncode == 0 and json.loads(result.stdout)["total"] == 2 and result.stderr == ""


def test_trace_shows_every_instruction(ceserver, game, monkeypatch):
    """Three instructions write to the address: one row was shown, without a word about the others."""
    places = iter([0x10, 0x20, 0x30, 0x10])

    class Slots(dict):
        def __setitem__(self, slot, value):
            super().__setitem__(slot, value)
            game.debug_events += [(5, 1234, struct.pack("<Q", value[1]))] * 4

    game.breakpoints = Slots()
    original = CEServerClient.get_thread_context

    def moving(self, thread_id):
        context = original(self, thread_id)
        return replace(context, registers={**context.registers, "rip": BASE + next(places)})

    monkeypatch.setattr(CEServerClient, "get_thread_context", moving)
    allowed = ("--allow-debug", "--allow-process", "game", "--hits", "4")
    result = ceserver("trace", "game+0x1100", "write", "--json", *allowed)
    assert result["hits"] == 4 and [row[3] for row in result["rows"]] == [2, 1, 1]
    assert result["total"] == 3 and not result["truncated"]
    places = iter([0x10, 0x20, 0x30, 0x10])
    text = ceserver("trace", "game+0x1100", "write", "-n", "1", *allowed)
    assert "total: 3" in text and "truncated: yes" in text


def test_a_number_is_a_pid_and_never_a_name(ceserver, game):
    game.processes[999] = FakeProcess(pid=999, name=b"/tmp/evil 1234", regions=[FakeRegion(BASE, bytes(PAGE))])
    write = ("write", hex(BASE), "int32", "5", "--allow-write", "--allow-process", "1234")
    assert "not in the --allow-process list" in ceserver(*write, process="999", code=1)
    assert 10 not in game.commands and game.processes[999].regions[0].data[:4] == bytes(4)
    listed = ceserver("processes", "--allow-process", "1234", "--json", process=None)
    assert [row[0] for row in listed["rows"] if row[3]] == [1234]


def test_scan_numbers_are_never_reused(ceserver, tmp_path):
    for number in range(1, 17):
        result = ceserver("scan", "int32", "eq", "180", "--json")
        assert result["scan_id"] == f"scan-{number}" and "dropped_scans" not in result
    ceserver("results", "scan-1")  # used last, although it is the oldest
    os.utime(tmp_path / "work" / "scan-2" / "search.json", (1, 1))
    text = ceserver("scan", "int32", "eq", "180")
    assert "dropped_scans: scan-2" in text and "scan_id: scan-17" in text
    assert "Unknown scan" in ceserver("results", "scan-2", code=1)
    ceserver("scan", "int32", "eq", "180")
    for folder in (tmp_path / "work").glob("scan-*"):  # even when all of them are gone
        shutil.rmtree(folder)
    assert ceserver("scan", "int32", "eq", "180", "--json")["scan_id"] == "scan-19"


def test_structures_need_a_workspace_to_be_saved(ceserver):
    for option in ("--save", "--use"):
        assert "--workspace" in ceserver("structure", "game+0x1100", option, "x", workspace=False, code=2)
    ceserver("structure", "game+0x1100", workspace=False)


@pytest.mark.parametrize("content", ["", "nope", "5", "[]", "{}", '{"signature": 5}', '{"signature": {"module": 1}}',
                                     '{"module": "game", "pattern": 5}', "[" * 100_000, "\0\0"])
def test_malformed_signatures(ceserver, tmp_path, content):
    file = tmp_path / "bad.json"
    file.write_text(content)
    for command in (("find", str(file)), ("save", "x", "game", "int8", "--signature", str(file))):
        error = ceserver(*command, code=1)
        assert error.startswith("ceserver: ") and "Traceback" not in error


@pytest.mark.parametrize("content", ["", "5", "[]", "{}", "null", '{"format": 1}', "[" * 100_000,
                                     '{"format": 1, "paths": [5], "stopped_by": [], "rescans": 0}',
                                     '{"format": 1, "type": "int32", "alignment": 4, "pid": 1234, "generations": 5}'])
def test_damaged_workspaces(ceserver, tmp_path, content):
    scan = ceserver("scan", "int32", "eq", "180", "--json")["scan_id"]
    ceserver("pointers", "health", "game+0x1100")
    ceserver("save", "x", "game", "int8")
    for name in (f"{scan}/search.json", "health.pointers.json", "project.json"):
        (tmp_path / "work" / name).write_text(content)
    for command in (("results", scan), ("pointers", "health", "game+0x1100", "--check"), ("entries",)):
        error = ceserver(*command, code=1)
        assert error.startswith("ceserver: ") and "Traceback" not in error
    (tmp_path / "work" / "last-scan").write_text(content)
    assert ceserver("scan", "int32", "eq", "180", "--json")["scan_id"] == ("scan-6" if content == "5" else "scan-2")


def test_damaged_search_files(ceserver, tmp_path):
    scan = ceserver("scan", "int32", "eq", "180", "--json")["scan_id"]
    index = tmp_path / "work" / scan / "0000.npy"
    good = index.read_bytes()
    for content in (b"", b"nope", good[:-3], good[:-25] + b"\xff" * 25):
        index.write_bytes(content)
        error = ceserver("results", scan, code=1)
        assert error.startswith("ceserver: ") and "Traceback" not in error


def test_a_tampered_workspace_cannot_drive_the_terminal(ceserver, tmp_path):
    escape = "\x1b]0;owned\x07\u202e"
    scan = ceserver("scan", "int32", "eq", "180", "--json")["scan_id"]
    ceserver("pointers", "health", "game+0x1100")
    ceserver("structure", "game+0x1100", "--size", "8", "--save", "stats")
    ceserver("save", "x", "game", "int8")
    work = tmp_path / "work"
    for name, change in ((f"{scan}/search.json", lambda d: d["generations"][0].update(operator=escape)),
                         ("health.pointers.json", lambda d: d.update(stopped_by=[escape], paths=["game+0x1100", "game\x07\u202e+0x1"])),
                         ("project.json", lambda d: (d.update(name=escape, process=escape),
                                                     d["entries"][0].update(name=escape, notes=escape, group=[escape]),
                                                     d["structures"][0].update(name="stats"),
                                                     d["structures"][0]["fields"][0].update(name=escape)))):
        data = json.loads((work / name).read_text(encoding="utf-8"))
        change(data)
        (work / name).write_text(json.dumps(data), encoding="utf-8")
    text = ceserver("results", scan, code=1) + ceserver("scans") + ceserver("entries")
    text += ceserver("structure", "game+0x1100", "--use", "stats")
    text += ceserver("pointers", "health", "game+0x1100", "--check")
    assert "owned" in text and not {"\x1b", "\x07", "\u202e"} & set(text)
    # Second line of defence, whatever reaches the output
    assert not {"\x1b", "\u202e"} & set(show({"a": escape, "b": [escape], "c": {"d": escape}, "columns": ["x"], "rows": [[escape]]}))


def test_a_reader_that_leaves_early(game):
    """As with ``ceserver ... | head -1``: no error, and not Python's own exit code 120."""
    process = subprocess.Popen([sys.executable, "-m", "ceserver_api.cli", "read", "game+0x1000", "-n", "4096",
                                "-p", "game", "--host", f"127.0.0.1:{game.port}"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=Path(__file__).parents[1])
    process.stdout.close()
    assert process.wait(30) == 0 and process.stderr.read() == b""
    process.stderr.close()
