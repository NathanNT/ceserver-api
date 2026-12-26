import _thread
import signal
import struct
import threading

import pytest
from fake_server import PAGE, FakeProcess, FakeRegion, FakeServer

from ceserver_api import BreakpointType, CEServerClient, ContinueMode, OpenProcessError, OperationFailedError

BASE = 0x30_0000


@pytest.fixture
def server():
    with FakeServer([FakeProcess(regions=[FakeRegion(BASE, bytes(PAGE))], threads=(1234, 1235))]) as server:
        yield server


@pytest.fixture
def client(server):
    with CEServerClient(port=server.port) as client:
        client.open_process(1234)
        yield client


def trap(server, address, thread_id=1235):
    server.debug_events.append((5, thread_id, struct.pack("<Q", address)))


def test_session(client, server):
    with client.debug() as session:
        assert session.max_shared_breakpoints == 4
        assert session.wait_event(0) is None  # start-up events were consumed
        session.set_breakpoint(BASE, BreakpointType.WRITE, 4, slot=1)
        assert server.breakpoints == {1: (-1, BASE, 1, 4)}
        trap(server, BASE)
        event = session.wait_event(1)
        assert (event.code, event.thread_id, event.address) == (5, 1235, BASE)
        with pytest.raises(OperationFailedError, match="Continue"):
            session.wait_event(0)
        session.continue_event(event)
        assert server.continued[-1] == (5, ContinueMode.IGNORE)
        server.debug_events.append((11, 1234, bytes(8)))
        session.continue_event(session.wait_event(1))
        assert server.continued[-1] == (11, ContinueMode.DELIVER)
        assert client.read_int32(BASE) == 0  # the first connection still works
    assert server.debugger_detached.wait(2)
    assert not server.debugger_closed_politely
    assert server.breakpoints == {}
    client.disconnect()
    assert server.handles == {}


def test_cleanup_after_an_error(client, server):
    with pytest.raises(RuntimeError):
        with client.debug() as session:
            session.set_breakpoint(BASE)
            trap(server, BASE)
            session.wait_event(1)
            with pytest.raises(OperationFailedError, match="already stopped"):
                session.suspend_thread(1235)
            assert session.suspend_thread(1234) == 1
            assert session.suspend_thread(1234) == 2
            raise RuntimeError
    assert server.debugger_detached.wait(2)
    assert server.debug_events == [] and server.breakpoints == {}
    assert not any(server.suspended.values())


@pytest.fixture
def ctrl_c():
    """Python's usual reaction to Ctrl-C, which a shell turns off for what it runs in the background."""
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, previous)


def test_ctrl_c_does_not_skip_the_cleanup(client, server, ctrl_c):
    with pytest.raises(KeyboardInterrupt):
        with client.debug() as session:
            session.set_breakpoint(BASE)
            threading.Timer(0.3, _thread.interrupt_main).start()
            session.wait_event(10)
    assert server.debugger_detached.wait(2)
    assert server.breakpoints == {} and client.read_int32(BASE) == 0


def test_suspended_threads_come_first(client, server):
    with client.debug() as session:
        session.suspend_thread(1234)
        for call in (session.wait_event, lambda: session.set_breakpoint(BASE), session.remove_breakpoint):
            with pytest.raises(OperationFailedError, match="suspended"):
                call()
        assert session.resume_thread(1234) == 0
        session.set_breakpoint(BASE)
        session.suspend_thread(1234)
        server.suspended.clear()  # even if the server lost count
    assert server.breakpoints == {} and server.debugger_detached.wait(2)


def test_thread_that_ends(client, server, caplog):
    with client.debug() as session:
        server.debug_events.append((-1, 1235, bytes(8)))
        event = session.wait_event(1)
        assert event.is_virtual and session.ended_threads == [1235]
        session.continue_event(event)
    assert "restart it" in caplog.text


def test_errors(client, server):
    with client.debug() as session:
        with pytest.raises(OperationFailedError):
            session.set_breakpoint(BASE, slot=4)
        for options in ({"size": 8}, {"size": 3}, {"slot": -1}):
            with pytest.raises(ValueError):
                session.set_breakpoint(BASE, BreakpointType.WRITE, **options)
        with pytest.raises(ValueError):
            session.set_breakpoint(BASE + 1, BreakpointType.WRITE, 4)
        with pytest.raises(OperationFailedError):
            session.resume_thread(1234)
    session.close()
    with pytest.raises(OperationFailedError):
        session.wait_event()
    server.processes.clear()
    with pytest.raises(OpenProcessError):
        client.debug().start()
