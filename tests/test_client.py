import math
import struct

import pytest
from fake_server import MAPPED, PAGE, PRIVATE, READONLY, FakeProcess, FakeRegion, FakeServer

from ceserver_api import (
    ABI, Architecture, CEServerClient, MemoryRegion, MemoryType, OperationFailedError, PageProtection,
    ProcessNotFoundError,
)
from ceserver_api.client import MAX_TRANSFER, split_process_name

BASE = 0x10_0000


@pytest.fixture
def target():
    return FakeProcess(regions=[FakeRegion(BASE, bytes(4 * PAGE)),
                                FakeRegion(BASE + 8 * PAGE, bytes(PAGE), READONLY, MAPPED)])


@pytest.fixture
def server(target):
    with FakeServer([target]) as server:
        yield server


@pytest.fixture
def client(server):
    with CEServerClient(port=server.port) as client:
        client.open_process(1234)
        yield client


@pytest.mark.parametrize("raw, path, name", [
    ("/usr/bin/python3.12 python3", "/usr/bin/python3.12", "python3"),
    ("/system/bin/app_process64 com.example.game:remote", "/system/bin/app_process64", "com.example.game:remote"),
    ("/usr/sbin/cron ", "/usr/sbin/cron", "cron"),
    ("/opt/My Game/run me /opt/My Game/run me", "/opt/My Game/run me", "run me"),
    ("/opt/My Game/game ./game", "/opt/My Game/game", "game"),
    ("/usr/bin/old (deleted) old", "/usr/bin/old", "old"),
    ("/usr/sbin/nginx nginx: master process /usr/sbin/nginx", "/usr/sbin/nginx",
     "nginx: master process /usr/sbin/nginx"),
    ("/usr/bin/wine64-preloader C:\\Games\\My Game\\game.exe", "/usr/bin/wine64-preloader", "game.exe"),
    ("", "", ""), ("   ", "", ""), (" ", "", ""), ("/", "/", "/"), ("x", "x", "x"),
])
def test_process_names(raw, path, name):
    assert split_process_name(raw) == (path, name)


def test_odd_names_do_not_break_the_process_list():
    processes = [FakeProcess(pid=i, name=n) for i, n in
                 enumerate([b"", b" ", b"\xff\xfe\x00", b"/bin/a a"], start=1)]
    with FakeServer(processes) as server, CEServerClient(port=server.port) as client:
        listed = client.enumerate_processes()
        assert [p.pid for p in listed] == [1, 2, 3, 4]
        assert listed[3].name == "a" and listed[3].raw_name == "/bin/a a"
        client.get_handle("a")
        assert client.pid == 4
        with pytest.raises(ProcessNotFoundError):
            client.get_handle("missing")


def test_scalars(client, target):
    region = target.regions[0].data
    struct.pack_into("<hHiIqQfd", region, 0, -2, 65534, -3, 2 ** 32 - 3, -4, 2 ** 64 - 4, 1.5, math.pi)
    assert client.read_byte(BASE) == 0xFE
    assert client.read_int16(BASE) == -2
    assert client.read_uint16(BASE + 2) == 65534
    assert client.read_int32(BASE + 4) == -3
    assert client.read_uint32(BASE + 8) == 2 ** 32 - 3
    assert client.read_int64(BASE + 12) == -4
    assert client.read_uint64(BASE + 20) == 2 ** 64 - 4
    assert client.read_float(BASE + 28) == 1.5
    assert client.read_double(BASE + 32) == math.pi
    assert client.read_uint64(BASE + 20, compress=9) == 2 ** 64 - 4


def test_partial_and_impossible_reads(client):
    end = BASE + 4 * PAGE
    for compress in (0, 1, 9):
        assert client.read_bytes(end - 10, 100, compress) == bytes(10)
        assert client.read_bytes(end, 100, compress) is None
        assert client.read_int32(end - 2, compress) is None  # 0.1.2 raised struct.error
        assert client.read_int32(end, compress) is None
    assert client.read_bytes(BASE, 0) is None
    assert client.read_many([(BASE, 4), (end, 4), (end - 1, 4)] * 200) == [bytes(4), None, b"\0"] * 200
    with pytest.raises(ValueError):
        client.read_bytes(BASE, 4, compress=10)
    with pytest.raises(ValueError):
        client.read_bytes(-1, 4)


def test_transfers_larger_than_one_request():
    size = MAX_TRANSFER + 3 * PAGE
    data = bytes(range(256)) * (size // 256)
    process = FakeProcess(regions=[FakeRegion(BASE, data)])
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        assert client.read_bytes(BASE, size) == data
        assert client.read_bytes(BASE, size, compress=1) == data
        assert client.write_bytes(BASE, data[::-1]).written == size
        assert process.regions[0].data == data[::-1]


def test_writes(client, target):
    memory = target.regions[0].data
    client.write_byte(BASE, b"\x07")
    client.write_byte(BASE + 1, -1)
    client.write_int16(BASE + 2, -2)
    client.write_uint32(BASE + 4, 2 ** 32 - 1)
    client.write_int64(BASE + 8, -5)
    client.write_float(BASE + 16, 1.5)
    client.write_double(BASE + 24, 2.5)
    assert memory[:4] == b"\x07\xff\xfe\xff" and memory[4:8] == b"\xff" * 4
    assert struct.unpack_from("<q", memory, 8) == (-5,)
    assert struct.unpack_from("<f", memory, 16) + struct.unpack_from("<d", memory, 24) == (1.5, 2.5)
    assert client.write_bytes(BASE + 4 * PAGE - 2, b"abcd").written == 2
    assert client.write_bytes(BASE + 8 * PAGE, b"abcd").written == 0  # read-only
    assert client.write_bytes(BASE, b"").written == 0
    with pytest.raises(OperationFailedError):
        client.write_bytes(BASE + 8 * PAGE, b"abcd", verify=True)
    with pytest.raises(OverflowError):
        client.write_int16(BASE, 40000)
    with pytest.raises(Exception, match="single byte"):
        client.write_byte(BASE, b"ab")


def test_strings(client, target):
    memory = target.regions[0].data
    client.write_bytes(BASE, "héllo\0junk".encode())
    assert client.read_str(BASE) == "héllo"
    client.write_str(BASE, "Aé中", unicode=True, terminate=True)
    assert memory[:8] == "Aé中\0".encode("utf-16-le")  # no byte order mark
    assert client.read_str(BASE, unicode=True) == "Aé中"  # 0.1.2 stopped at the first zero byte
    assert client.read_str(BASE, length=3, unicode=True) == "A"
    for mark, encoding in ((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        client.write_bytes(BASE, mark + "Zoé\0".encode(encoding))
        assert client.read_str(BASE, unicode=True) == "Zoé"
    # U+0100 U+0061 is 00 01 61 00: two zero bytes that are not a terminator
    client.write_bytes(BASE, "aĀa\0".encode("utf-16-le"))
    assert client.read_str(BASE, unicode=True) == "aĀa"
    assert client.read_str(0x5000) is None


@pytest.mark.parametrize("arch, size, code", [(0, 4, "I"), (1, 8, "Q"), (2, 4, "I"), (3, 8, "Q")])
def test_pointers_follow_the_target_architecture(arch, size, code):
    memory = bytearray(b"\xEE" * PAGE)  # a 64-bit read in a 32-bit target would pick up the EEs
    tag = 0xB4 << 56 if arch == 3 else 0
    struct.pack_into("<" + code, memory, 0, (BASE + 0x100) | tag)
    struct.pack_into("<" + code, memory, 0x110, (BASE + 0x200) | tag)
    struct.pack_into("<" + code, memory, 0x300, 12)
    process = FakeProcess(arch=arch, regions=[FakeRegion(BASE, memory)])
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        assert client.get_architecture() == Architecture(arch) and client.pointer_size == size
        assert client.read_ptr(BASE) == BASE + 0x100
        assert client.read_ptr(BASE + 0x300) is None
        assert client.read_pointer_chain(BASE, [0, 0x10]) == BASE + 0x200
        assert client.resolve_pointer(BASE, [0x10, 0x24]) == BASE + 0x224
        assert client.resolve_pointer(BASE + 0x300, [0]) is None
        assert client.resolve_pointer(BASE, []) == BASE


def test_regions(client, target):
    assert client.enumerate_regions() == [
        MemoryRegion(BASE, 4 * PAGE, PageProtection.READWRITE, MemoryType(PRIVATE)),
        MemoryRegion(BASE + 8 * PAGE, PAGE, PageProtection.READONLY, MemoryType(MAPPED))]
    region = client.query_region(BASE + PAGE + 5)
    assert (region.base, region.end, region.writable, region.is_mapped) == (BASE + PAGE, BASE + 4 * PAGE, True, True)
    hole = client.query_region(BASE + 5 * PAGE)
    assert not hole.is_mapped and hole.end == BASE + 8 * PAGE
    assert client.query_region(BASE + 100 * PAGE) is None


def test_region_list_failure_is_reported_at_once(client, server):
    server.handles.clear()  # the server now stays silent on CMD_VIRTUALQUERYEXFULL
    with pytest.raises(OperationFailedError):
        client.enumerate_regions(timeout=30)
    assert client.get_abi() == ABI.SYSTEM_V  # the stream is still in step


def test_region_count_equal_to_the_version_number():
    process = FakeProcess(regions=[FakeRegion(BASE + 2 * i * PAGE, bytes(PAGE)) for i in range(6)])
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        assert [r.base for r in client.enumerate_regions()] == [r.base for r in process.regions]


def test_handles_are_released(server):
    client = CEServerClient(port=server.port)
    client.connect()
    for _ in range(3):
        client.open_process(1234)
    client.disconnect()
    assert server.handles == {}


def test_options(client, server):
    # Upstream answers nothing useful until the options have been listed once
    assert client.get_option_value("optMSO") == "2"
    client.set_option_value("optAWSO", "1")
    assert client.get_option_value("optAWSO") == "1"
    assert client.get_option_value("nope") is None
    assert [o["name"] for o in client.get_options()] == ["optMSO", "optAWSO"]
    assert client.read_int32(BASE) == 0  # 0.1.2 sent three stray bytes here, and lost its place
    with pytest.raises(ValueError):
        client.get_option_value("")


def test_alloc_protect_free(client, server):
    address = client.alloc(100)
    assert client.query_region(address).protection == PageProtection.READWRITE
    assert client.change_protection(address, PAGE, PageProtection.READONLY) == PageProtection.READWRITE
    client.free(address, PAGE)
    with pytest.raises(OperationFailedError):
        client.free(address, PAGE)
    with pytest.raises(ValueError):
        client.alloc(PAGE, PageProtection.NOACCESS)
    server.extension_available = False
    with pytest.raises(OperationFailedError):
        client.alloc(PAGE)
    with pytest.raises(OperationFailedError):  # the server itself reports success here
        client.change_protection(BASE, PAGE, PageProtection.READONLY)
    assert client.alloc(PAGE, use_extension=False)


def test_thread_context(client, server):
    context = client.get_thread_context(1234)
    assert context.architecture == Architecture.X86_64
    assert context.registers["r15"] == 0 and context.registers["gs"] == 26
    assert context.instruction_pointer == 16
    with pytest.raises(OperationFailedError):
        client.get_thread_context(5)
    assert server.contexts_asked == [1234]


@pytest.mark.parametrize("wide", [True, False])
def test_module_sizes_come_from_memory(wide):
    """As with a program linked by LLD at a fixed address, for which ceserver says 0."""
    header = bytearray(PAGE)
    layout = "<IIQQQQQQ" if wide else "<IIIIIIII"
    segments = [(0x100_0000, 0x206C), (0x100_3070, 0x4D5F), (0x100_8DD0, 0x8D38)]
    header[:6] = b"\x7fELF" + bytes([2 if wide else 1, 1])
    struct.pack_into("<Q" if wide else "<I", header, 32 if wide else 28, 64)
    struct.pack_into("<HH", header, 54 if wide else 42, struct.calcsize(layout), 4)
    for i, (address, size) in enumerate(segments):
        fields = (1, 5, 0, address, address, size, size, 4096) if wide else (1, 0, address, address, size, size, 5, 4096)
        struct.pack_into(layout, header, 64 + i * struct.calcsize(layout), *fields)
    process = FakeProcess(regions=[FakeRegion(BASE, header), FakeRegion(BASE + 8 * PAGE, bytes(PAGE))], modules=[
        (BASE, 0, 0, 0, b"/opt/game"), (BASE + 8 * PAGE, 0, 500, 0, b"/opt/plain")])
    with FakeServer([process]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        assert [m.size for m in client.enumerate_modules()] == [0x11B08, 500]
        for damage in (b"\xff\xff", b"\0\0"):  # hostile counts are ignored
            header[56 if wide else 44:58 if wide else 46] = damage
            process.regions[0].data[:] = header
            assert client.enumerate_modules()[0].size == 0
