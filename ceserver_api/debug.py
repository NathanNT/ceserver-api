"""Hardware breakpoints and debug events.

What upstream does, and what this module does about it:

* The connection that sends CMD_STARTDEBUG becomes the server's debugger thread.
  A session therefore opens a connection of its own.
* CMD_STOPDEBUG exists in ceserver.h but nothing handles it. The server only
  detaches when that connection is dropped *without* CMD_CLOSECONNECTION; after
  a polite close, its thread sleeps forever and the target stays traced.
* Detaching waits for every thread to stop, which never ends if one is already
  stopped. Pending events and suspended threads are released first.
* CMD_SUSPENDTHREAD and CMD_RESUMETHREAD only work under the debugger.
"""
from __future__ import annotations

import logging
import struct
import time
from enum import IntEnum
from typing import TYPE_CHECKING

from .commands import CeserverCommand as CE_CMD
from .data_classes import DebugEvent, ThreadContext
from .errors import CEServerError, OperationFailedError
from .structs import (
    CeContinueFromDebugEventInput, CeDebugEvent, CeRemoveBreakpointInput, CeSetBreakpointInput,
    CeSuspendThreadInput, CeWaitForDebugEventInput,
)

if TYPE_CHECKING:
    from .client import CEServerClient

# Linux numbers, whatever the client runs on
SIGTRAP = 5
SIGSTOP = 19
ALL_THREADS = -1


class BreakpointType(IntEnum):
    EXECUTE = 0
    WRITE = 1
    #: x86 has no read-only breakpoint: the server uses ACCESS instead.
    READ = 2
    ACCESS = 3


class ContinueMode(IntEnum):
    #: Let the program receive the signal.
    DELIVER = 0
    #: Drop the signal: what breakpoints and stops need.
    IGNORE = 1
    #: Drop the signal and stop again after one instruction.
    STEP = 2


class DebugSession:
    """A debugger attached to the process opened by *client*.

    Use it as a context manager: a session left open keeps the target traced,
    and possibly stopped. Threads created after the start are not followed, and
    calls must come from one thread at a time.
    """

    def __init__(self, client: CEServerClient):
        self.log = logging.getLogger(__name__)
        self._client = client
        self._connection: CEServerClient | None = None
        self._breakpoints: dict[int, BreakpointType] = {}
        self._used_slots: dict[int, BreakpointType] = {}
        self._pending: DebugEvent | None = None
        self._suspended: dict[int, int] = {}
        #: Hardware breakpoints available, filled in when the session starts.
        self.max_breakpoints = 0
        self.max_watchpoints = 0
        self.max_shared_breakpoints = 0

    def __enter__(self) -> DebugSession:
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    @property
    def active(self) -> bool:
        return self._connection is not None and self._connection.connected

    def _call(self, command: CE_CMD, payload: bytes, timeout: float | None = None) -> int:
        if not self.active:
            raise OperationFailedError("The debug session is not active")
        connection = self._connection
        with connection._transaction(timeout):
            connection._send_command(command, payload)
            return connection._recv_int32()

    def start(self):
        from .client import CEServerClient
        client = self._client
        client._require_handle()
        connection = CEServerClient(client.host, client.port, client.timeout, client.connect_timeout)
        connection.connect()
        try:
            handle = connection.open_process(client.pid)
            with connection._transaction():
                connection._send_command(CE_CMD.CMD_STARTDEBUG, struct.pack("<I", handle))
                attached = connection._recv_int32()
        except BaseException:
            connection._abort()
            raise
        if not attached:
            connection.disconnect()
            raise OperationFailedError(
                f"ceserver could not attach a debugger to process {client.pid} (not enough rights, "
                "or another debugger is attached)")
        self._connection = connection
        # Attaching queues "process" and "thread" events and stops every thread
        # once. Go through them so that the caller only sees what happens next.
        try:
            self._settle()
        except BaseException:
            self.close()
            raise

    def _settle(self, quiet: float = 0.1, limit: float = 5.0) -> int:
        """Go through the events already there; returns how many were traps."""
        deadline = time.monotonic() + limit
        traps = 0
        while time.monotonic() < deadline:
            event = self._poll(quiet)
            if event is None:
                break
            traps += event.code == SIGTRAP
            if event.code == DebugEvent.CREATE_PROCESS:
                self.max_breakpoints = event.max_breakpoints
                self.max_watchpoints = event.max_watchpoints
                self.max_shared_breakpoints = event.max_shared_breakpoints
            self.continue_event(event)
        return traps

    def _poll(self, seconds: float) -> DebugEvent | None:
        connection = self._connection
        if not self.active:
            raise OperationFailedError("The debug session is not active")
        payload = CeWaitForDebugEventInput.build(
            {"hProcess": connection._require_handle(), "timeout": max(0, int(seconds * 1000))})
        with connection._transaction(seconds + connection.timeout):
            connection._send_command(CE_CMD.CMD_WAITFORDEBUGEVENT, payload)
            if not connection._recv_int32():
                return None
            raw = connection._recv_exact(CeDebugEvent.sizeof())
        fields = CeDebugEvent.parse(raw)
        if fields.debugevent == DebugEvent.CREATE_PROCESS:
            event = DebugEvent(fields.debugevent, fields.threadid, 0, *raw[12:15])
        else:
            address = fields.address if fields.debugevent == SIGTRAP else 0
            event = DebugEvent(fields.debugevent, fields.threadid, address)
        self._pending = event
        return event

    def wait_event(self, timeout: float = 1.0) -> DebugEvent | None:
        """Next event, or None after *timeout* seconds.

        The thread it names is stopped until :meth:`continue_event` is called,
        which must happen before waiting again. Plain stops, a by-product of
        setting breakpoints, are resumed silently.
        """
        if self._pending is not None:
            raise OperationFailedError("Continue the previous event before waiting for another one")
        deadline = time.monotonic() + timeout
        while True:
            # Short waits: the server cannot serve this connection meanwhile
            event = self._poll(min(0.25, max(0.0, deadline - time.monotonic())))
            if event is not None:
                if event.code != SIGSTOP:
                    return event
                self.continue_event(event)
            if time.monotonic() >= deadline:
                return None

    def continue_event(self, event: DebugEvent, mode: ContinueMode | None = None):
        """Resume the thread stopped by *event*.

        By default SIGTRAP and SIGSTOP are dropped, and any other signal is
        delivered to the program.
        """
        if mode is None:
            ours = event.is_virtual or event.code in (SIGTRAP, SIGSTOP)
            mode = ContinueMode.IGNORE if ours else ContinueMode.DELIVER
        result = self._call(CE_CMD.CMD_CONTINUEFROMDEBUGEVENT, CeContinueFromDebugEventInput.build({
            "hProcess": self._connection._require_handle(), "tid": event.thread_id, "ignore": int(mode)}))
        self._pending = None
        if not result:
            raise OperationFailedError(f"Could not resume thread {event.thread_id}")

    def set_breakpoint(self, address: int, kind: BreakpointType = BreakpointType.EXECUTE,
                       size: int = 1, slot: int = 0, thread_id: int = ALL_THREADS):
        """Set hardware breakpoint number *slot* (0-3 on x86).

        :param size: bytes watched, 1, 2 or 4, aligned on that size. An execute
            breakpoint always covers 1 (4 on ARM, chosen by the server).
        """
        kind = BreakpointType(kind)
        if slot < 0:
            raise ValueError("slot cannot be negative")
        if size not in (1, 2, 4):
            raise ValueError("size must be 1, 2 or 4")  # upstream turns 8 into 4
        if kind == BreakpointType.EXECUTE:
            size = 1
        if address % size:
            raise ValueError("The address must be a multiple of the size")
        if slot in self._breakpoints:
            # The server only adds bits to the control register: clear it first
            self.remove_breakpoint(slot)
        result = self._call(CE_CMD.CMD_SETBREAKPOINT, CeSetBreakpointInput.build({
            "hProcess": self._connection._require_handle(), "tid": thread_id, "debugreg": slot,
            "Address": address, "bptype": int(kind), "bpsize": size}))
        # Some threads may have it even if the server reports a failure
        self._breakpoints[slot] = kind
        if not result:
            self.remove_breakpoint(slot, check=False)
            raise OperationFailedError(f"ceserver could not set a breakpoint at {address:#x}")

    def remove_breakpoint(self, slot: int = 0, check: bool = True):
        kind = self._breakpoints.pop(slot, None)
        if kind is None:
            return
        self._used_slots[slot] = kind
        self._clear_slot(slot, kind, check)

    def _clear_slot(self, slot: int, kind: BreakpointType, check: bool):
        result = self._call(CE_CMD.CMD_REMOVEBREAKPOINT, CeRemoveBreakpointInput.build({
            "hProcess": self._connection._require_handle(), "tid": ALL_THREADS & 0xFFFF_FFFF,
            "debugreg": slot, "wasWatchpoint": int(kind != BreakpointType.EXECUTE)}))
        if check and not result:
            raise OperationFailedError(f"ceserver could not remove breakpoint {slot}")

    def suspend_thread(self, thread_id: int) -> int:
        """Stop a thread; returns its suspend count."""
        result = self._call(CE_CMD.CMD_SUSPENDTHREAD, CeSuspendThreadInput.build(
            {"hProcess": self._connection._require_handle(), "tid": thread_id}))
        if result < 1:
            raise OperationFailedError(f"Could not suspend thread {thread_id}")
        self._suspended[thread_id] = result
        return result

    def resume_thread(self, thread_id: int) -> int:
        """Undo one :meth:`suspend_thread`; the thread runs again at 0."""
        result = self._call(CE_CMD.CMD_RESUMETHREAD, CeSuspendThreadInput.build(
            {"hProcess": self._connection._require_handle(), "tid": thread_id}))
        if result < 0:
            raise OperationFailedError(f"Could not resume thread {thread_id}")
        if result:
            self._suspended[thread_id] = result
        else:
            self._suspended.pop(thread_id, None)
        return result

    def get_thread_context(self, thread_id: int) -> ThreadContext:
        if not self.active:
            raise OperationFailedError("The debug session is not active")
        return self._connection.get_thread_context(thread_id)

    def close(self):
        """Remove breakpoints, resume everything and detach. Safe to call twice."""
        connection, client = self._connection, self._client
        if connection is None:
            return
        try:
            if connection.connected:
                self._used_slots.update(self._breakpoints)
                self._breakpoints.clear()
                for thread_id, count in list(self._suspended.items()):
                    for _ in range(count):
                        self.resume_thread(thread_id)
                # When several threads are stopped at once, the server clears the
                # breakpoint of the current one only. A breakpoint left behind
                # would kill the program after detaching, so repeat until quiet.
                for _ in range(40):
                    for slot, kind in self._used_slots.items():
                        self._clear_slot(slot, kind, check=False)
                    if self._pending is not None:
                        self.continue_event(self._pending)
                    elif not self._settle(limit=0.3):
                        break
                else:
                    self.log.warning("Breakpoints still firing while detaching")
        except CEServerError as exc:
            self.log.warning("Incomplete debugger cleanup, the target may stay stopped: %s", exc)
        finally:
            self._connection = None
            handle = connection.handle
            connection._abort()  # see the module's notes: no CMD_CLOSECONNECTION here
            if handle and client.connected:
                try:
                    client.close_handle(handle)
                except CEServerError:
                    pass


def signal_name(code: int) -> str:
    """Readable name of an event code, using Linux signal numbers."""
    names = {-2: "CREATE_PROCESS", -1: "CREATE_OR_EXIT_THREAD", 4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT",
             7: "SIGBUS", 8: "SIGFPE", 9: "SIGKILL", 10: "SIGUSR1", 11: "SIGSEGV", 12: "SIGUSR2",
             13: "SIGPIPE", 14: "SIGALRM", 15: "SIGTERM", 17: "SIGCHLD", 18: "SIGCONT", 19: "SIGSTOP"}
    return names.get(code, f"signal {code}")
