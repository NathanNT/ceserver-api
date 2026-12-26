"""The defect corrected by patches/ceserver-detach.patch, before and after. See patches/README.md."""
import os
import subprocess
import sys
import time

import pytest
import test_real
from test_real import CESERVER_DIR, PORT, start, stop, tell

from ceserver_api import BreakpointType, CEServerClient

PATCHED = os.environ.get("CESERVER_PATCHED_DIR")
pytestmark = pytest.mark.skipif(not (CESERVER_DIR and PATCHED), reason="CESERVER_PATCHED_DIR is not set")


def linux(*command):
    if sys.platform == "win32":
        command = ("wsl", "-d", os.environ.get("CESERVER_WSL", "Ubuntu-24.04"), "-u",
                   os.environ.get("CESERVER_WSL_USER", "nobody"), "--exec", *command)
    return subprocess.run(command, capture_output=True, text=True).stdout


def processor_time(pid):
    """Seconds used by a process so far."""
    fields = linux("cat", f"/proc/{pid}/stat").rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / 100


def traced(pid, thread):
    return "TracerPid:\t0\n" not in linux("cat", f"/proc/{pid}/task/{thread}/status")


@pytest.mark.parametrize("patched", [False, True])
def test_a_thread_that_ends_while_debugged(monkeypatch, patched):
    monkeypatch.setattr(test_real, "CESERVER_DIR", PATCHED if patched else CESERVER_DIR)
    port = PORT + 8 + patched
    process, target = start(port)
    try:
        with CEServerClient(port=port) as client:
            client.open_process(target.pid)
            server = next(p.pid for p in client.enumerate_processes() if f"-p{port}" in linux(
                "cat", f"/proc/{p.pid}/cmdline").replace("\0", ""))
            tell(process, b"t")
            ending = (set(client.enumerate_threads()) - {target.pid, *target.workers}).pop()
            with client.debug() as session:
                tell(process, b"x")
                while event := session.wait_event(0.5):
                    session.continue_event(event)
                assert session.ended_threads == [ending]
            time.sleep(0.5)
            before = processor_time(server)
            time.sleep(1)
            busy = processor_time(server) - before
            assert (busy < 0.2) == patched, f"{busy} s of processor time in one second"
            if patched:
                assert not any(traced(target.pid, t) for t in (target.pid, *target.workers))
                with client.debug() as session:  # and the server is still able to debug
                    session.set_breakpoint(target.ticks, BreakpointType.WRITE, 4)
                    assert session.wait_event(3)
                assert not any(traced(target.pid, t) for t in (target.pid, *target.workers))
    finally:
        stop(process)


def test_dropping_a_session_with_a_stopped_thread(monkeypatch):
    """The program goes on even if the debugger vanishes at the worst time."""
    monkeypatch.setattr(test_real, "CESERVER_DIR", PATCHED)
    process, target = start(PORT + 10)
    try:
        with CEServerClient(port=PORT + 10) as client:
            client.open_process(target.pid)
            session = client.debug()
            session.start()
            session.set_breakpoint(target.watched, BreakpointType.WRITE, 4)
            assert session.wait_event(3)
            session.remove_breakpoint()
            session._connection._abort()  # as if this program had been killed
            time.sleep(0.5)
            assert not any(traced(target.pid, t) for t in (target.pid, *target.workers))
            before = client.read_uint32(target.ticks)
            time.sleep(0.5)
            assert client.read_uint32(target.ticks) - before > 25
    finally:
        stop(process)
