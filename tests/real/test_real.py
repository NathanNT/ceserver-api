"""Tests against a real ceserver, built from upstream sources.

Skipped unless CESERVER_DIR names the directory that holds the ``ceserver``
binary (a Linux path). On Windows it is run through WSL. See docs/en/testing.md.

    CESERVER_DIR=/path/to/bin pytest tests/real
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from ceserver_api import (
    Architecture, BreakpointType, CEServerClient, OperationFailedError, PageProtection, RegionFlags,
)

CESERVER_DIR = os.environ.get("CESERVER_DIR")
# Below the range systems give to outgoing connections, which could take the port first
PORT = int(os.environ.get("CESERVER_TEST_PORT", "27900"))
pytestmark = pytest.mark.skipif(not CESERVER_DIR, reason="CESERVER_DIR is not set")


def start(port, *extra):
    script = Path(__file__).with_name("harness.sh").as_posix()
    command = ["bash", script]
    if sys.platform == "win32":
        distribution = os.environ.get("CESERVER_WSL", "Ubuntu-24.04")
        drive, rest = script.split(":", 1)
        user = os.environ.get("CESERVER_WSL_USER", "nobody")  # never root
        command = ["wsl", "-d", distribution, "-u", user, "--exec", "bash", f"/mnt/{drive.lower()}{rest}"]
    process = subprocess.Popen([*command, CESERVER_DIR, str(port), *extra],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    line = process.stdout.readline()
    assert line, "the harness did not start"
    return process, SimpleNamespace(**json.loads(line))


def tell(process, command):
    """Send a command to the target, which answers with its score."""
    process.stdin.write(command + b"\n")
    process.stdin.flush()
    while True:
        line = process.stdout.readline().strip()
        if line.lstrip(b"-").isdigit():  # ceserver's extension prints there too
            return int(line)
        assert line


def stop(process):
    process.stdin.close()
    process.wait(15)


@pytest.fixture(scope="module")
def running():
    process, target = start(PORT)
    yield process, target
    stop(process)


@pytest.fixture
def target(running):
    return running[1]


@pytest.fixture
def client(target):
    with CEServerClient(port=PORT) as client:
        client.open_process(target.pid)
        yield client


def assert_running(client, target):
    """Both worker threads still count."""
    before = client.read_uint32(target.ticks)
    time.sleep(0.5)
    assert client.read_uint32(target.ticks) - before > 25  # 50 expected, half of it with one thread


def test_identity(client, target):
    assert client.server_version == 6
    assert client.server_version_string == "CHEATENGINE Network 2.3"
    assert not client.is_android()
    assert client.get_architecture() == Architecture.X86_64
    assert (target.pid, "ce_target") in [(p.pid, p.name) for p in client.enumerate_processes()]
    assert {"ce_target", "libc.so.6"} <= {m.name for m in client.enumerate_modules()}
    assert set(client.enumerate_threads()) >= {target.pid, *target.workers}


def test_known_values(client, target):
    base = target.known
    assert client.read_byte(base) == 251
    assert client.read_int16(base + 2) == -12345
    assert client.read_uint16(base + 4) == 54321
    assert client.read_int32(base + 8) == -123456789
    assert client.read_uint32(base + 12) == 3000000000
    assert client.read_int64(base + 16) == -1234567890123456789
    assert client.read_uint64(base + 24) == 12345678901234567890
    assert client.read_float(base + 32) == pytest.approx(3.14)
    assert client.read_double(base + 40) == 2.718281828459045
    assert client.read_str(target.utf8) == "héllo ceserver"
    assert client.read_str(target.utf16, unicode=True) == "Widé中"
    address = client.resolve_pointer(target.root, [16, 16, 24])
    assert address == target.third_value and client.read_uint32(address) == 777


def test_large_and_compressed_reads(client, target):
    data = client.read_bytes(target.area, target.area_size)
    assert len(data) == target.area_size
    for level in (1, 6, 9):
        assert client.read_bytes(target.area, 1 << 20, compress=level) == data[:1 << 20]
    end = target.area + target.area_size
    for level in (0, 1):
        assert client.read_bytes(end - 100, 4096, compress=level) == data[-100:]
        assert client.read_bytes(end, 10, compress=level) is None
    assert client.read_many([(end - 4, 4), (end, 4), (target.area, 4)] * 300) == [data[-4:], None, data[:4]] * 300


def test_regions(client, target):
    regions = client.enumerate_regions()
    area = next(r for r in regions if r.base <= target.area < r.end)
    assert area.writable and not area.executable
    code = next(r for r in regions if r.base <= target.touch < r.end)
    assert code.executable and not code.writable
    assert client.query_region(target.area).end == area.end
    assert not client.query_region(target.area + target.area_size).is_mapped
    assert 0 < len(client.enumerate_regions(RegionFlags.NO_SHARED)) <= len(regions)


@pytest.mark.parametrize("method", ["server", "client"])
def test_aob_scan(client, target, method):
    end = target.area + target.area_size
    found = client.aob_scan("4B 00 ?? 04 C3 03 FE 1A", start=target.area, end=end, method=method)
    assert [a - target.area for a in found] == [100, 5 * 4096 - 3, target.area_size - 8]
    assert found.method == method
    exact = client.aob_scan("4B 00 A7 04 C3 03 FE 1A", start=target.area, end=end, method=method)
    assert exact == found[:2]


def test_value_scan(client, target, running):
    process, _ = running
    client.write_int32(target.score, 31337)
    scan = client.value_scan("int32", writable=True)
    scan.first("eq", 31337)
    assert (target.score, 31337) in scan.results()
    assert tell(process, b"-") == 31332
    scan.next("decreased")
    assert tell(process, b"+") == 31337
    scan.next("eq", 31337)
    assert scan.results() == [(target.score, 31337)]


def test_writes(client, target):
    assert client.write_bytes(target.area + 8192, b"written", verify=True).written == 7
    assert client.read_bytes(target.area + 8192, 7) == b"written"
    # The server claims 8 bytes here, none of which was written
    assert client.write_bytes(target.area + target.area_size, bytes(16)).written < 16
    with pytest.raises(OperationFailedError):
        client.write_bytes(target.area + target.area_size, bytes(16), verify=True)


def test_options(client):
    assert client.get_option_value("optMSO") == "2"
    assert "optAWSO" in [o["name"] for o in client.get_options()]


def test_alloc_through_ptrace(client, target):
    address = client.alloc(8192, use_extension=False)
    client.write_bytes(address, b"hello", verify=True)
    assert_running(client, target)


def test_alloc_protect_free_through_the_extension(client, target):
    address = client.alloc(8192, PageProtection.EXECUTE_READWRITE, use_extension=True)
    assert client.change_protection(address, 4096, PageProtection.READONLY) == PageProtection.EXECUTE_READWRITE
    assert not client.query_region(address).writable
    assert client.query_region(address + 4096).writable
    client.free(address, 8192)
    after = client.query_region(address)
    assert after is None or not after.is_mapped or after.protection != PageProtection.READONLY
    with pytest.raises(OperationFailedError):
        client.change_protection(target.area + 1, 4096, PageProtection.READONLY)
    assert_running(client, target)


def test_registers_without_a_debugger(client, target):
    context = client.get_thread_context(target.workers[0])
    region = client.query_region(context.instruction_pointer)
    assert region.executable
    with pytest.raises(OperationFailedError):
        client.get_thread_context(2 ** 22 + 1)
    assert_running(client, target)


def test_debugger(client, target):
    with client.debug() as session:
        assert session.max_shared_breakpoints == 4
        for kind, address, size in ((BreakpointType.WRITE, target.watched, 4),
                                    (BreakpointType.EXECUTE, target.touch, 1),
                                    (BreakpointType.ACCESS, target.ticks, 4)):
            session.set_breakpoint(address, kind, size)
            for _ in range(5):
                event = session.wait_event(3)
                assert event.code == 5 and event.address == address and event.thread_id in target.workers
                pointer = session.get_thread_context(event.thread_id).instruction_pointer
                if kind == BreakpointType.EXECUTE:
                    assert pointer == target.touch
                else:
                    assert client.query_region(pointer).executable
                session.continue_event(event)
            session.remove_breakpoint()
        while event := session.wait_event(0.2):  # hits that were already queued
            session.continue_event(event)
        assert_running(client, target)
        assert [session.suspend_thread(target.workers[0]) for _ in range(2)] == [1, 2]
        before = client.read_uint32(target.watched)  # only written by this thread
        time.sleep(0.2)
        assert client.read_uint32(target.watched) == before
        assert [session.resume_thread(target.workers[0]) for _ in range(2)] == [1, 0]
        assert_running(client, target)
    assert_running(client, target)


def test_detaching_at_a_bad_moment(client, target, caplog):
    """Leave with a hit pending, others queued and a thread suspended, many times."""
    for _ in range(10):
        with client.debug() as session:
            session.set_breakpoint(target.ticks, BreakpointType.ACCESS, 4)
            stopped = session.wait_event(3).thread_id
            session.suspend_thread(next(w for w in target.workers if w != stopped))
        assert client.write_int32(target.score, 5).written == 4  # not handed to the departing debugger
        assert_running(client, target)  # a breakpoint left behind would have killed it
    assert "cleanup" not in caplog.text and "while detaching" not in caplog.text


def test_32_bit_target():
    process, target = start(PORT + 1, "32")
    try:
        with CEServerClient(port=PORT + 1) as client:
            client.open_process(target.pid)
            assert client.get_architecture() == Architecture.I386
            assert client.pointer_size == 4
            assert client.resolve_pointer(target.root, [4, 8]) == target.value
            assert client.read_int32(target.value) == 3232
    finally:
        stop(process)
