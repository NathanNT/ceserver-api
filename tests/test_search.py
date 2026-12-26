import random
import struct

import pytest

np = pytest.importorskip("numpy")

from fake_server import PAGE, READONLY, FakeProcess, FakeRegion, FakeServer  # noqa: E402

from ceserver_api import CEServerClient, OperationFailedError  # noqa: E402
from ceserver_api import search as search_module  # noqa: E402
from ceserver_api.search import DENSE, FULL, SPARSE, ZERO, Search, Snapshot, group_search  # noqa: E402

BASE = 0x50_0000


@pytest.fixture(autouse=True)
def small_blocks(monkeypatch):
    monkeypatch.setattr(search_module, "BLOCK", 2 * PAGE)
    monkeypatch.setattr(search_module, "BATCH", 2)


@pytest.fixture
def live():
    generator = random.Random(3)
    noise = np.random.default_rng(3).integers(-50, 50, 5 * PAGE // 4, "<i4").tobytes()
    regions = [FakeRegion(BASE, noise), FakeRegion(BASE + 5 * PAGE, bytes(3 * PAGE)),
               FakeRegion(BASE + 20 * PAGE, bytes(PAGE), readable=False),
               FakeRegion(BASE + 30 * PAGE, noise[:PAGE], READONLY)]
    with FakeServer([FakeProcess(regions=regions)]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        yield client, regions, generator


def model(regions, kind, step):
    """Every slot of the writable regions, computed the slow way."""
    size = struct.calcsize("<" + kind)
    found = {}
    for region in regions[:2]:
        for offset in range(0, len(region.data) - size + 1, step):
            found[region.base + offset] = struct.unpack_from("<" + kind, region.data, offset)[0]
    return found


@pytest.mark.parametrize("name, kind, step", [("int32", "i", 4), ("int32", "i", 1), ("uint16", "H", 2),
                                              ("float", "f", 4), ("int8", "b", 1), ("uint64", "Q", 8)])
def test_every_operator_against_a_slow_model(live, tmp_path, name, kind, step):
    client, regions, generator = live
    search = Search.create(tmp_path / "s", client, name, alignment=step)
    expected = model(regions, kind, step)
    assert search.first("unknown") == len(expected)
    assert search.results(0, 10 ** 6) == list(expected.items()) or kind == "f"  # NaN != NaN
    steps = [("changed", lambda o, n: o != n), ("unchanged", lambda o, n: o == n),
             ("lt", lambda o, n: n < 40), ("increased", lambda o, n: n > o),
             ("decreased", lambda o, n: n < o), ("gt", lambda o, n: n > -40), ("ne", lambda o, n: n != 7)]
    for turn, (operator, rule) in enumerate(steps[:2] * 2 + steps[2:]):
        for _ in range(3000 if operator != "unchanged" else 40):
            offset = generator.randrange(0, len(regions[0].data) // 4) * 4
            struct.pack_into("<i", regions[0].data, offset, generator.randrange(-50, 50))
        now = model(regions, kind, step)
        kept = {a: now[a] for a, old in expected.items() if rule(old, now[a])}
        if operator == "changed" and turn == 0:
            search_copy = kept
        value = {"lt": 40, "gt": -40, "ne": 7}.get(operator)
        if name.startswith("uint") and value is not None and value < 0:
            break
        assert search.next(operator, value) == len(kept), operator
        assert [a for a, _ in search.results(0, 10 ** 6)] == list(kept)
        expected = kept
        if turn == 0:  # start again from everything, to reach the other operators with matches left
            assert search_copy == kept
            search.undo()
            search.undo()
            assert search.first("unknown") == len(now)
            expected = now
    offset = min(3, len(expected))
    assert search.results(offset, 5) == list(expected.items())[offset:offset + 5] or kind == "f"
    assert list(search.addresses()) == list(expected)


def test_storage_kinds(live, tmp_path):
    client, regions, _ = live
    search = Search.create(tmp_path / "s", client, "int32")
    search.first("unknown")
    assert set(search._load_index(0)["kind"]) == {FULL, ZERO}
    assert search.disk_bytes < 6 * PAGE  # the zero region costs nothing
    search.next("lt", 40)
    assert DENSE in search._load_index(1)["kind"]
    search.next("eq", 11)
    assert set(search._load_index(2)["kind"]) == {SPARSE}


def test_differences(live, tmp_path):
    client, regions, _ = live
    struct.pack_into("<iiif", regions[1].data, 0, 100, 2 ** 31 - 1, 5, 1.5)
    ints = Search.create(tmp_path / "i", client, "int32")
    ints.first("unknown")
    floats = Search.create(tmp_path / "f", client, "float")
    floats.first("between", 1, 2)
    struct.pack_into("<iiif", regions[1].data, 0, 95, -2 ** 31 + 4, 5, 1.75)
    assert ints.next("increased_by", 5) == 1  # wrapped around, as the program would
    ints.undo()
    assert ints.next("decreased_by", 5) == 1
    assert ints.results() == [(BASE + 5 * PAGE, 95)]
    assert floats.next("increased_by", 0.25) == 1


def test_stop_and_resume_in_another_program(live, tmp_path):
    client, regions, _ = live
    whole = Search.create(tmp_path / "whole", client, "int32")
    whole.first("lt", 0)
    parts = Search.create(tmp_path / "parts", client, "int32")
    parts.first("lt", 0, time_limit=0)
    assert parts.pending["done"] == 2 and parts.pending["total"] > 2 and len(parts) == 0
    with pytest.raises(ValueError, match="resume"):
        parts.next("changed")
    # A crash after the checkpoint leaves rubbish at the end of the file
    with open(parts._path(0, "dat"), "ab") as file:
        file.write(b"rubbish")
    parts = Search.open(tmp_path / "parts", client)
    rounds = 0
    while parts.pending:
        parts.resume(time_limit=0)
        rounds += 1
    assert rounds >= 1 and parts.results(0, 10 ** 6) == whole.results(0, 10 ** 6)
    parts.next("lt", -10, time_limit=0)
    parts.undo()
    assert len(parts) == len(whole)


def test_interruption_loses_one_batch_only(live, tmp_path):
    client, *_ = live
    search = Search.create(tmp_path / "s", client, "int32")

    def stop(done, total):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        search.first("unknown", progress=stop)
    search = Search.open(tmp_path / "s", client)
    assert search.pending["done"] == 2
    assert search.resume() == 8 * PAGE // 4


def test_opening_without_or_with_the_wrong_process(live, tmp_path):
    client, *_ = live
    search = Search.create(tmp_path / "s", client, "int32")
    search.first("eq", 3)
    offline = Search.open(tmp_path / "s")
    assert offline.results() == search.results()
    with pytest.raises(OperationFailedError):
        offline.next("changed")
    client.pid = 99
    with pytest.raises(OperationFailedError):
        Search.open(tmp_path / "s", client)
    with pytest.raises(FileExistsError):
        Search.create(tmp_path / "s", client, "int32")
    offline.delete()
    assert not (tmp_path / "s").exists()


def test_memory_that_goes_away(live, tmp_path):
    client, regions, _ = live
    search = Search.create(tmp_path / "s", client, "int32", writable=None)
    assert search.first("unknown") == 9 * PAGE // 4
    assert search.generations[0]["unreadable_bytes"] == PAGE
    regions[1].readable = False
    assert search.next("unchanged") == 6 * PAGE // 4


def test_bad_values(live, tmp_path):
    client, *_ = live
    with pytest.raises(ValueError):
        Search.create(tmp_path / "x", client, "int32", alignment=3)
    search = Search.create(tmp_path / "s", client, "uint8")
    for arguments in (("eq", 300), ("eq",), ("changed",), ("between", 5, 1)):
        with pytest.raises(ValueError):
            search.first(*arguments)
    assert search.first("gt", 300) == 0
    assert search.results() == [] and search.next("changed") == 0


def test_snapshots(live, tmp_path):
    client, regions, _ = live
    before = Snapshot.capture(tmp_path / "a", client)
    assert before.memory_bytes == 8 * PAGE
    assert before.diff(client) == []
    regions[0].data[100:104] = b"\xaa\xbb\xcc\xdd"
    regions[0].data[106] ^= 0xFF
    regions[1].data[2 * PAGE + 5] = 1
    changes = before.diff(client)
    assert [(c.address - BASE, len(c.new)) for c in changes] == [(100, 7), (7 * PAGE + 5, 1)]
    assert changes[0].new[:4] == b"\xaa\xbb\xcc\xdd" and changes[1] .old == b"\0"
    after = Snapshot.capture(tmp_path / "b", client)
    assert before.diff(after) == changes and len(before.diff(after, max_changes=1)) == 1
    assert after.read_bytes(BASE + 5 * PAGE - 2, 4) == bytes(regions[0].data[-2:]) + b"\0\0"
    assert after.read_bytes(BASE + 8 * PAGE - 1, 9) == b"\0" and after.read_bytes(1, 1) is None
    with pytest.raises(FileExistsError):
        Snapshot.capture(tmp_path / "a", client)
    (tmp_path / "c").write_bytes(b"CESNAP01" + bytes(8))
    with pytest.raises(ValueError, match="finished"):
        Snapshot(tmp_path / "c")


def test_groups(live):
    client, regions, _ = live
    zone, data = BASE + 5 * PAGE, regions[1].data
    struct.pack_into("<i4xfi", data, 2 * PAGE - 8, 1000, 2.5, 777)  # across a block limit
    struct.pack_into("<fii", data, 0x40, 2.5, 777, 1000)
    struct.pack_into("<ii", data, 0x200, 1000, 777)
    group = [("int32", 1000), ("float", 2.5), ("int32", 777)]
    found = group_search(client, group, window=32)
    assert [g.address - zone for g in found] == [0x40, 2 * PAGE - 8]
    assert found[0].addresses == (zone + 0x48, zone + 0x40, zone + 0x44)
    assert [g.address - zone for g in group_search(client, group, window=32, ordered=True)] == [2 * PAGE - 8]
    assert group_search(client, group, window=14) == [found[0]]
    struct.pack_into("<ii", data, 0x300, 555, 555)
    twice = group_search(client, [("int32", 555), ("int32", 555)], window=8)
    assert [g.addresses for g in twice] == [(zone + 0x300, zone + 0x304)]
    assert group_search(client, [("int32", 555)] * 3, window=64) == []
    with pytest.raises(ValueError):
        group_search(client, [("int32", 1)])
