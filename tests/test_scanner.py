import random
import struct

import pytest
from fake_server import EXECUTE_READ, PAGE, READONLY, FakeProcess, FakeRegion, FakeServer

from ceserver_api import BytePattern, CEServerClient

BASE = 0x20_0000


@pytest.mark.parametrize("text, values, masks", [
    ("4B 00 ?? 04", b"\x4b\0\0\x04", b"\xff\xff\0\xff"),
    ("4b00??04", b"\x4b\0\0\x04", b"\xff\xff\0\xff"),
    ("4B ? * 04", b"\x4b\0\0\x04", b"\xff\0\0\xff"),
    ("4? ?B", b"\x40\x0b", b"\xf0\x0f"),
])
def test_pattern_parsing(text, values, masks):
    pattern = BytePattern(text)
    assert (pattern.values, pattern.masks) == (values, masks)


@pytest.mark.parametrize("text", ["", "?? ??", "4B 0", "XY", "4B 0x00", b""])
def test_bad_patterns(text):
    with pytest.raises(ValueError):
        BytePattern(text)


def test_pattern_matching():
    data = bytes(range(256)) + b"\n\n\n" + b"]^-\\"
    assert list(BytePattern("0A 0A").find_all(data)) == [256, 257]
    assert list(BytePattern("0A ??").find_all(b"\n\n")) == [0]  # newline is a byte like any other
    assert list(BytePattern("4? 4F").find_all(data)) == [0x4E]
    assert list(BytePattern("?1 A2").find_all(data)) == [0xA1]
    for value in range(256):  # every byte value must be escaped properly
        assert list(BytePattern(bytes([value])).find_all(bytes(range(256)))) == [value]
        assert value in list(BytePattern("%X?" % (value >> 4)).find_all(bytes(range(256))))
        assert value in list(BytePattern("?%X" % (value & 15)).find_all(bytes(range(256))))
    assert BytePattern("4B 0? ??").server_buffers()[-1] == 0


@pytest.fixture
def scanned():
    """Two touching regions, one unreadable, one executable, with a pattern in awkward places."""
    generator = random.Random(1)
    first = bytearray(generator.randbytes(6 * PAGE))
    second = bytearray(generator.randbytes(2 * PAGE))
    code = bytearray(PAGE)
    needle = bytes.fromhex("4B00A704C303FE1A")
    places = [0, 100, 2 * PAGE - 3, 4 * PAGE - 8, 5 * PAGE - 1, 6 * PAGE - 5]
    both = first + second
    for place in places:
        both[place:place + 8] = needle
    both[-8:] = needle
    code[50:58] = needle
    second_base = BASE + 6 * PAGE
    regions = [FakeRegion(BASE, both[:6 * PAGE]), FakeRegion(second_base, both[6 * PAGE:], READONLY),
               FakeRegion(BASE + 20 * PAGE, bytes(64 * PAGE), READONLY, readable=False),
               FakeRegion(BASE + 100 * PAGE, code, EXECUTE_READ)]
    expected = [BASE + p for p in places] + [BASE + 8 * PAGE - 8, BASE + 100 * PAGE + 50]
    with FakeServer([FakeProcess(regions=regions)]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        yield client, expected, server


@pytest.mark.parametrize("method", ["server", "client", "auto"])
def test_aob_scan(scanned, method):
    client, expected, server = scanned
    result = client.aob_scan("4B 00 ?? 04 C3 03 FE 1A", method=method)
    assert result == expected
    assert result.method == ("client" if method == "client" else "server")
    assert result.stats.complete
    assert (200 in server.commands) == (method != "client")
    assert client.aob_scan("4B 00 A7 04 C3 03 FE 1B", method=method) == []


def test_upstream_alone_misses_matches_across_pages(scanned):
    from ceserver_api.scanner import _server_request
    client, expected, _ = scanned
    hits = list(_server_request(client, BytePattern("4B 00 ?? 04 C3 03 FE 1A"), BASE, BASE + 6 * PAGE, 1, 10))
    assert hits == [BASE, BASE + 100, BASE + 4 * PAGE - 8]


@pytest.mark.parametrize("method", ["server", "client"])
def test_aob_filters(scanned, method):
    client, expected, _ = scanned
    pattern = "4B 00 A7 04 C3 03 FE 1A"

    def scan(**options):
        return client.aob_scan(pattern, method=method, **options)

    assert scan(executable=True) == expected[-1:]
    assert scan(writable=True) == expected[:5]  # the sixth ends in the read-only region
    assert scan(start=expected[1], end=expected[4] + 8) == expected[1:5]
    assert scan(start=expected[1] + 1, end=expected[4] + 7) == expected[2:4]
    assert scan(alignment=4) == [a for a in expected if a % 4 == 0]
    limited = scan(max_results=3)
    assert len(limited) == 3 and limited.stats.truncated and set(limited) <= set(expected)
    assert not scan(max_results=len(expected)).stats.truncated
    assert scan(time_limit=0).stats.timed_out


def test_unreadable_memory_is_reported(scanned):
    client, *_ = scanned
    for method in ("server", "client"):
        assert client.aob_scan("4B 00 A7 04", method=method).stats.unreadable_bytes == 64 * PAGE


def test_large_regions_and_time_limits(scanned, monkeypatch):
    client, expected, server = scanned
    monkeypatch.setattr("ceserver_api.scanner.SERVER_MAX_REGION", 2 * PAGE)
    pattern = "4B 00 A7 04 C3 03 FE 1A"
    result = client.aob_scan(pattern, time_limit=60)
    assert result == expected and result.method == "mixed" and server.commands.count(200) == 2
    assert client.aob_scan(pattern).method == "server"


def test_aob_method_choice(scanned):
    client, expected, _ = scanned
    result = client.aob_scan("4B 00 A? 04 C3 03 FE 1A")
    assert result == expected and result.method == "client"
    with pytest.raises(ValueError, match="half-byte"):
        client.aob_scan("4B A?", method="server")
    client.server_version = 5
    assert client.aob_scan("4B 00 A7 04 C3 03 FE 1A").method == "client"
    with pytest.raises(ValueError):
        client.aob_scan("4B", method="nope")


def test_both_methods_agree_on_random_memory():
    generator = random.Random(7)
    regions = [FakeRegion(BASE + i * 4 * PAGE, bytes(generator.choices(b"\0\1", k=(2 + 2 * (i % 2)) * PAGE)))
               for i in range(4)]
    with FakeServer([FakeProcess(regions=regions)]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        for pattern in ("00 01 ?? 00 00 00 ?? 01 01 01 01 01", "01 ?? 01 01 01 01 01 01 01 01 01", "01"):
            found = client.aob_scan(pattern, method="server")
            assert found == client.aob_scan(pattern, method="client")
            assert len(found) > 3


def value_memory():
    memory = bytearray(3 * PAGE)
    struct.pack_into("<i", memory, 0x100, 100)
    struct.pack_into("<i", memory, 0x200, 100)
    struct.pack_into("<i", memory, 0x301, 100)  # not aligned
    struct.pack_into("<i", memory, PAGE - 2, 100)  # not aligned, across pages
    struct.pack_into("<f", memory, 0x400, 3.14)
    struct.pack_into("<d", memory, 0x408, -0.5)
    struct.pack_into("<q", memory, 0x410, -2 ** 40)
    return memory


@pytest.fixture
def values():
    region = FakeRegion(BASE, value_memory())
    tail = FakeRegion(BASE + 10 * PAGE, struct.pack("<i", 100) * 4 + bytes(PAGE - 16))
    with FakeServer([FakeProcess(regions=[region, tail])]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        yield client, region, tail, server


def test_value_scan_and_refinement(values):
    client, region, tail, server = values
    scan = client.value_scan("int32")
    assert scan.first("eq", 100) == 6
    assert [a - BASE for a, _ in scan.results(0, 2)] == [0x100, 0x200]
    struct.pack_into("<i", region.data, 0x100, 95)
    struct.pack_into("<i", region.data, 0x200, 105)
    assert client.value_scan("int32").first("between", 95, 105) == 6
    assert scan.next("changed") == 2
    struct.pack_into("<i", region.data, 0x100, 90)
    assert scan.next("decreased") == 1
    assert scan.results() == [(BASE + 0x100, 90)]
    assert scan.next("unchanged") == 1
    assert scan.next("ne", 90) == 0


def test_value_scan_survives_unmapped_memory(values):
    client, region, tail, server = values
    scan = client.value_scan("int32")
    scan.first("eq", 100)
    process = next(iter(server.processes.values()))
    process.regions.remove(tail)
    assert scan.refresh()[-1] == (BASE + 10 * PAGE + 12, None)
    assert scan.next("unchanged") == 2


def test_value_scan_alignment_and_filters(values):
    client, *_ = values
    scan = client.value_scan("int32", alignment=1, end=BASE + 3 * PAGE)
    assert scan.first("eq", 100) == 4
    assert [a - BASE for a, _ in scan.results()] == [0x100, 0x200, 0x301, PAGE - 2]
    scan = client.value_scan("int32", alignment=1, end=BASE + 3 * PAGE)
    scan.first("between", 100, 100.0.__int__())
    assert len(scan) == 4
    assert client.value_scan("int32", alignment=0x100).first("eq", 100) == 3
    limited = client.value_scan("int32", max_results=2)
    assert limited.first("eq", 100) == 2 and limited.truncated


@pytest.mark.parametrize("kind, operator, args, offset", [
    ("float", "eq", (3.14,), 0x400), ("float", "gt", (3,), 0x400), ("double", "lt", (-0.25,), 0x408),
    ("double", "eq", (-0.5,), 0x408), ("int64", "lt", (-5,), 0x410), ("int64", "eq", (-2 ** 40,), 0x410),
])
def test_value_types(values, kind, operator, args, offset):
    client, *_ = values
    scan = client.value_scan(kind)
    scan.first(operator, *args)
    assert BASE + offset in [a for a, _ in scan.results()]


def test_zero_matches_negative_zero():
    memory = bytearray(b"\xff" * PAGE)
    struct.pack_into("<dd", memory, 0, 0.0, -0.0)
    with FakeServer([FakeProcess(regions=[FakeRegion(BASE, memory)])]) as server, \
            CEServerClient(port=server.port) as client:
        client.open_process(1234)
        assert client.value_scan("double").first("eq", 0) == 2


def test_unaligned_start_loses_nothing(monkeypatch):
    monkeypatch.setattr("ceserver_api.scanner.CHUNK", 2 * PAGE)
    memory = bytearray(6 * PAGE)
    places = [0x100, 2 * PAGE, 4 * PAGE - 4, 4 * PAGE]
    for place in places:
        struct.pack_into("<i", memory, place, 77)
    with FakeServer([FakeProcess(regions=[FakeRegion(BASE, memory)])]) as server, \
            CEServerClient(port=server.port) as client:
        client.open_process(1234)
        for start in range(5):
            for alignment in (None, 1):
                scan = client.value_scan("int32", start=BASE + start, alignment=alignment)
                scan.first("eq", 77)
                assert [a - BASE for a, _ in scan.results()] == places


def test_value_scan_errors(values):
    client, *_ = values
    scan = client.value_scan("uint8")
    for call in (lambda: scan.next("changed"), lambda: scan.first("eq", 256), lambda: scan.first("eq", None),
                 lambda: scan.first("eq", 1.5), lambda: scan.first("between", 5), lambda: scan.first("between", 5, 1),
                 lambda: scan.first("changed", 1), lambda: scan.first("eq", float("nan")),
                 lambda: client.value_scan("int128"), lambda: client.value_scan("int8", alignment=3),
                 lambda: client.value_scan("float").first("eq", 1e300)):
        with pytest.raises(ValueError):
            call()
