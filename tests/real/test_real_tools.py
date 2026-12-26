"""Finding things again after a restart and in another build. See test_real.py."""
import time

import pytest

pytest.importorskip("numpy")
pytest.importorskip("capstone")
pytest.importorskip("elftools")

from test_real import CESERVER_DIR, PORT, start, stop  # noqa: E402

from ceserver_api import BreakpointType, CEServerClient, OperationFailedError  # noqa: E402
from ceserver_api.code import (  # noqa: E402
    disassemble, find_references, instruction_before, make_data_signature, make_signature,
)
from ceserver_api.pointers import PointerScan, pointer_scan  # noqa: E402
from ceserver_api.structures import guess_structure  # noqa: E402
from ceserver_api.symbols import Symbols  # noqa: E402
from ceserver_api.tracing import trace_accesses  # noqa: E402

pytestmark = pytest.mark.skipif(not CESERVER_DIR, reason="CESERVER_DIR is not set")


@pytest.fixture
def quest():
    """Start a build of the game: ``target, client = quest("quest")``."""
    opened = []

    def begin(build="quest"):
        port = PORT + 4 + len(opened)
        process, target = start(port, build)
        client = CEServerClient(port=port)
        opened.append((process, client))
        client.connect()
        client.open_process(target.pid)
        target.process = process
        return target, client

    yield begin
    for process, client in opened:
        client.disconnect()
        stop(process)


def ask(process, command):
    process.stdin.write(command + b"\n")
    process.stdin.flush()
    return tuple(map(int, process.stdout.readline().split()))


def test_pointer_paths_survive_a_restart(quest, tmp_path):
    first, client = quest()
    scan = pointer_scan(client, first.health, max_depth=4, max_offset=256)
    assert scan.paths and all(place == first.health for place in scan.resolve(client))
    scan.save(tmp_path / "health.json")
    second, client = quest()
    assert second.health != first.health
    kept = PointerScan.load(tmp_path / "health.json").rescan(client, second.health)
    # world -> players[0] -> stats -> health. Shorter paths through a neighbour on the heap may exist too
    best = next(p for p in kept.paths if p.offsets == (0x10, 0x8, 0x0))
    assert best.module == "ce_target" and best.resolve(client) == second.health
    assert ask(second.process, b"h 30") == (150, 325)
    assert client.read_int32(best.resolve(client)) == 150


def test_signatures_survive_a_new_build(quest):
    first, client = quest("quest")
    first_client = client
    code = {name: make_signature(client, getattr(first, name)) for name in ("hurt", "earn", "walk")}
    data = {name: make_data_signature(client, getattr(first, name)) for name in ("world", "difficulty")}
    for name, signature in {**code, **data}.items():
        assert signature.find(client) == getattr(first, name)
    second, client = quest("quest2")
    assert second.hurt - client.get_module_base("ce_target") != code["hurt"].find(first_client) - \
        first_client.get_module_base("ce_target")  # the function did move inside the module
    for name, signature in data.items():
        assert signature.kind == "rip" and signature.find(client) == getattr(second, name), name
    for name, signature in code.items():
        assert signature.find(client) == getattr(second, name), (name, signature)


def test_code_tools(quest):
    target, client = quest()
    code = disassemble(client, target.hurt, 12)
    assert code[0].address == target.hurt and len(code) == 12
    used = find_references(client, target.difficulty)
    assert len([a for a in used if target.hurt <= a < target.hurt + 64]) == 1
    for before, after in zip(code, code[1:]):
        assert instruction_before(client, after.address) == before
    with pytest.raises(OperationFailedError):
        make_signature(client, target.health)


def test_symbols(quest):
    target, client = quest()
    symbols = Symbols(client)
    assert symbols.find("hurt") == target.hurt and symbols.find("world", "ce_target") == target.world
    assert symbols.describe(target.hurt + 4) == "ce_target!hurt+0x4"
    assert symbols.describe(target.difficulty) == "ce_target!difficulty"
    malloc = symbols.find("malloc", "libc.so.6")
    assert symbols.describe(malloc).startswith("libc.so.6!") and symbols.describe(target.health) is None
    assert client.query_region(malloc).executable
    with pytest.raises(OperationFailedError, match="too large"):
        client.read_module_file("libc.so.6", 1000)
    with pytest.raises(OperationFailedError, match="No module"):
        client.read_module_file("/etc/passwd")


def test_structures(quest):
    target, client = quest()
    guess = guess_structure(client, [target.stats, target.other_stats], 48)
    assert [(f.offset, f.type) for f in guess.fields] == [
        (0, "int32"), (4, "int32"), (8, "float"), (12, "int32"), (16, "double"), (24, "text")]
    rows = guess.compare(client, [target.stats, target.other_stats])
    assert rows[0][1:] == ([180, 95], False) and rows[3][1:] == ([7, 7], True)
    assert rows[5][1] == ["Alinor", "Bertrand"]
    time.sleep(0.1)  # positions are zero until the first step
    player = guess_structure(client, [target.player, target.other_player], 32)
    assert [f.type for f in player.fields][:5] == ["pointer", "pointer", "int32", "float", "float"]


def test_what_writes_an_address(quest):
    target, client = quest()
    trace = trace_accesses(client, target.x, max_hits=5)
    symbols = Symbols(client)
    assert trace.hits == 5 and len(trace.accesses) == 1 and not trace.ended_threads
    access = trace.accesses[0]
    assert symbols.describe(access.address).startswith("ce_target!walk+")
    assert access.instruction.text.startswith(("movss dword ptr [r", "vmovss dword ptr [r")) and access.instruction.end > access.address
    runs = trace_accesses(client, target.walk, BreakpointType.EXECUTE, max_hits=3)
    assert runs.accesses[0].address == target.walk and runs.hits == 3
    assert ask(target.process, b"h 10") == (170, 325)
