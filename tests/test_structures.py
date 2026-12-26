import struct

import pytest

pytest.importorskip("numpy")
pytest.importorskip("elftools")

from fake_server import PAGE, FakeProcess, FakeRegion, FakeServer  # noqa: E402

from ceserver_api import CEServerClient, OperationFailedError  # noqa: E402
from ceserver_api.structures import Field, Structure, guess_structure  # noqa: E402
from ceserver_api.symbols import ElfSymbols  # noqa: E402

BASE = 0x60_0000
LAYOUT = "<QiffI16sdQI"


@pytest.fixture
def client():
    memory = bytearray(PAGE)
    struct.pack_into(LAYOUT, memory, 0, BASE + 0x800, 12, 1.5, -3.25, 0xDEADBEEF, "Zoé".encode(), 1e6 / 3, 0x7E57_1DE5_9ABC_DEF1, 0)
    struct.pack_into(LAYOUT, memory, 0x100, 0, -70000, 0.0, 99.5, 0xFEEDFACE, b"", 0.001, 0x7E57_1DE5_9ABC_0123, 0)
    with FakeServer([FakeProcess(regions=[FakeRegion(BASE, memory)])]) as server, \
            CEServerClient(port=server.port) as client:
        client.open_process(1234)
        yield client


def test_guess_from_two_instances(client):
    guess = guess_structure(client, [BASE, BASE + 0x100], struct.calcsize(LAYOUT))
    assert [(f.offset, f.type) for f in guess.fields] == [
        (0, "pointer"), (8, "int32"), (12, "float"), (16, "float"), (20, "uint32"), (24, "text"), (40, "double"),
        (48, "uint64"), (56, "int32")]
    assert guess.fields[5].length == 16
    assert guess.fields[0].confidence > guess.fields[7].confidence
    rows = guess.compare(client, [BASE, BASE + 0x100, 0x10])
    assert rows[1][1] == [12, -70000, None] and rows[5][1] == ["Zoé", "", None]
    with pytest.raises(ValueError):
        guess_structure(client, [0x10], 64)
    with pytest.raises(ValueError):
        guess_structure(client, [], 64)


def test_save_and_export():
    structure = Structure("player stats", 32, [Field(8, "float", "speed"), Field(0, "int32", "health"),
                                              Field(16, "text", "9 lives", 10)])
    assert Structure.from_dict(structure.to_dict()) == structure
    assert [f.offset for f in structure.fields] == [0, 8, 16]
    text = structure.to_c()
    assert "player_stats {" in text and "int32_t health;" in text and "uint8_t _gap_4[4];" in text
    assert "char field_10[10];" in text and "uint8_t _gap_1a[6];" in text


@pytest.mark.parametrize("fields, size", [([Field(0, "code")], 8), ([Field(4, "int64")], 8), ([Field(-4, "int32")], 8),
                                          ([Field(0, "text")], 8), ([], 0), ([], 10 ** 9)])
def test_invalid_structures(fields, size):
    with pytest.raises(ValueError):
        Structure("x", size, fields)


@pytest.mark.parametrize("content", [b"", b"\x7fELF", b"\x7fELF\x02\x01\x01" + bytes(200), b"MZ" * 100])
def test_damaged_files(content):
    with pytest.raises(OperationFailedError):
        ElfSymbols(content)
