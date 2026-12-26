import random
import struct

import pytest

np = pytest.importorskip("numpy")

from fake_server import PAGE, FakeProcess, FakeRegion, FakeServer  # noqa: E402

from ceserver_api import CEServerClient  # noqa: E402
from ceserver_api.addresses import AddressExpression  # noqa: E402
from ceserver_api.pointers import PointerMap, PointerScan, pointer_scan  # noqa: E402

MODULE, HEAP = 0x40_0000, 0x90_0000


def program(shift=0, code="Q", arch=1, tag=0, detour=True):
    """module+0x100 -> A; A+0x20 -> B; B+0x48 is the target. module+0x208 -> C; C+0x10 -> A."""
    size = struct.calcsize(code)
    heap = HEAP + shift
    data, memory = bytearray(PAGE), bytearray(4 * PAGE)
    a, b, c = (0x340 if not shift else 0x680), 0x1200, 0x2800
    generator = random.Random(shift)
    for _ in range(200):  # integers that point nowhere
        struct.pack_into("<" + code, memory, generator.randrange(0x3000, 0x3ff0) // 8 * 8, generator.randrange(2 ** 31))
    struct.pack_into("<" + code, data, 0x100, heap + a | tag)
    struct.pack_into("<" + code, memory, a + 0x20, heap + b | tag)
    struct.pack_into("<" + code, memory, b, heap + b | tag)  # a loop
    if detour:
        struct.pack_into("<" + code, data, 0x208, heap + c | tag)
        struct.pack_into("<" + code, memory, c + 0x10, heap + a | tag)
    assert size in (4, 8)
    process = FakeProcess(arch=arch, regions=[FakeRegion(MODULE + shift, data), FakeRegion(heap, memory)],
                          modules=[(MODULE + shift, 0, PAGE, 0, b"/opt/game")])
    return process, heap + b + 0x48


@pytest.mark.parametrize("code, arch, tag", [("Q", 1, 0), ("I", 0, 0), ("Q", 3, 0xB4 << 56)])
def test_scan_save_and_rescan(tmp_path, code, arch, tag):
    process, target = program(0, code, arch, tag)
    direct = AddressExpression("game", 0x100, (0x20, 0x48))
    longer = AddressExpression("game", 0x208, (0x10, 0x20, 0x48))
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        scan = pointer_scan(client, target, max_offset=0x100)
        assert scan.paths[0] == direct and longer in scan.paths and not scan.stopped_by
        assert all(place == target for place in scan.resolve(client))
        assert [p.resolve(client) for p in scan.paths[:2]] == [target] * 2
        assert pointer_scan(client, target, max_depth=2, max_offset=0x100).paths == [direct]
        assert pointer_scan(client, target, max_offset=0x40).paths == []
        with pytest.raises(ValueError, match="named exactly"):
            pointer_scan(client, target, max_offset=0x100, modules=["other"])
        assert pointer_scan(client, MODULE + 0x500).paths == [AddressExpression("game", 0x500)]
        scan.save(tmp_path / "scan.json")

    # Another start: everything has moved, and one of the paths no longer exists
    process, target = program(0x70_0000, code, arch, tag, detour=False)
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        kept = PointerScan.load(tmp_path / "scan.json").rescan(client, target)
        assert kept.paths[0] == direct and longer not in kept.paths and kept.rescans == 1


def test_limits():
    process, target = program()
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        memory = PointerMap(client)
        assert len(memory) == 5
        assert "max_results" in pointer_scan(client, target, max_results=1, pointer_map=memory).stopped_by
        assert "max_nodes" in pointer_scan(client, target, max_nodes=1, pointer_map=memory).stopped_by
        with pytest.raises(ValueError):
            pointer_scan(client, target, max_depth=0)
