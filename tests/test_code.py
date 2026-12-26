import struct

import pytest

pytest.importorskip("numpy")
pytest.importorskip("capstone")

from fake_server import EXECUTE_READ, PAGE, FakeProcess, FakeRegion, FakeServer  # noqa: E402

from ceserver_api import Architecture, CEServerClient, OperationFailedError  # noqa: E402
from ceserver_api.code import (  # noqa: E402
    Signature, decode, disassemble, find_references, instruction_before, make_data_signature, make_signature,
)

BASE = 0x40_0000
NOP = 0xD503201F


def adrp(register, page, at):
    pages = (page - (at & ~0xFFF)) >> 12
    return 0x90000000 | (pages & 3) << 29 | (pages >> 2 & 0x7FFFF) << 5 | register


def arm64(moved):
    """A function that loads a global, at a place and with offsets that depend on *moved*."""
    words = [NOP] * 1024
    start = 0x200 // 4 + moved
    data = BASE + 2 * PAGE + 0x340 + 8 * moved
    words[start:start + 8] = [
        0xA9BF7BFD,                                        # stp x29, x30, [sp, #-16]!
        0x910003FD,                                        # mov x29, sp
        adrp(8, data & ~0xFFF, BASE + 4 * start + 8),      # adrp x8, page
        0xB9400100 | (data & 0xFFF) // 4 << 10,            # ldr w0, [x8, #low]
        0x94000000 | (100 + moved),                        # bl somewhere
        0x52800541,                                        # mov w1, #42
        0x1B017C00,                                        # mul w0, w0, w1
        0xD65F03C0]                                        # ret
    code = struct.pack("<1024I", *words)
    return FakeProcess(arch=3, regions=[FakeRegion(BASE, code, EXECUTE_READ), FakeRegion(BASE + 2 * PAGE, bytes(PAGE))],
                       modules=[(BASE, 0, 3 * PAGE, 0, b"/data/app/libgame.so")]), BASE + 4 * start, data


def test_arm64_signatures_follow_the_code():
    """Checked on made-up memory only: no device was available."""
    process, function, data = arm64(0)
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        assert [i.text for i in disassemble(client, function, 3)][1] == "mov x29, sp"
        assert find_references(client, data) == [function + 8]
        code, value = make_signature(client, function), make_data_signature(client, data)
        assert value.kind == "adrp" and code.find(client) == function and value.find(client) == data
        assert instruction_before(client, function + 4).address == function
    process, function, data = arm64(5)
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        assert code.find(client) == function and value.find(client) == data


def test_signatures_must_be_unique():
    block = bytes.fromhex("554889E5B801000000 5DC3".replace(" ", ""))
    process = FakeProcess(regions=[FakeRegion(BASE, (block + b"\x90" * 53) * 64, EXECUTE_READ)],
                          modules=[(BASE, 0, PAGE, 0, b"/opt/game")])
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        with pytest.raises(OperationFailedError, match="elsewhere"):
            make_signature(client, BASE)
        with pytest.raises(OperationFailedError, match="several"):
            Signature("game", "55 48 89 E5").find(client)
        with pytest.raises(OperationFailedError, match="nothing"):
            Signature("game", "55 48 89 E6").find(client)
        with pytest.raises(OperationFailedError, match="refers"):
            make_data_signature(client, BASE + 0x800)


def test_targets():
    call = decode(bytes.fromhex("E8FB000000"), 0x1000, Architecture.X86_64)[0]
    load = decode(bytes.fromhex("8B0510000000"), 0x1000, Architecture.X86_64)[0]
    assert (call.target, load.target) == (0x1100, 0x1016)
    assert decode(struct.pack("<I", 0x94000004), 0x1000, Architecture.ARM64)[0].target == 0x1010
    assert decode(b"\x06", 0, Architecture.X86_64) == []


@pytest.mark.parametrize("change", [{"kind": "exec"}, {"pattern": "zz"}, {"addend": "1"}, {"operand": -1}, {"module": 5}])
def test_signatures_from_files_are_checked(change):
    good = Signature("game", "55 ?? 89", "rip", 0, 1, 5).to_dict()
    assert Signature.from_dict(good).operand == 1
    with pytest.raises(ValueError):
        Signature.from_dict({**good, **change})
