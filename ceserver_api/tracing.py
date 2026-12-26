"""What executes, writes or reads an address, found with a hardware breakpoint."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .data_classes import Architecture
from .debug import SIGTRAP, BreakpointType, signal_name

if TYPE_CHECKING:
    from .client import CEServerClient
    from .code import Instruction


@dataclass
class Access:
    """One instruction that touched the address."""
    #: Address of the instruction; when it cannot be told, the one that follows it.
    address: int
    instruction: Instruction | None
    hits: int = 0
    threads: set[int] = field(default_factory=set)
    #: Registers at the last hit, after the access.
    registers: dict[str, int] = field(default_factory=dict)


@dataclass
class Trace:
    accesses: list[Access]
    hits: int
    #: Signals the program received meanwhile, other than the breakpoint's.
    other_signals: list[str]
    #: Threads that ended meanwhile: ceserver must then be restarted, see ``debug.py``.
    ended_threads: list[int]


def trace_accesses(client: CEServerClient, address: int, kind: BreakpointType = BreakpointType.WRITE, size: int = 4, *,
                   max_hits: int = 100, seconds: float = 5.0) -> Trace:
    """Attach a debugger, count which instructions touch *address*, then detach.

    x86 has no read-only breakpoint: ``READ`` and ``ACCESS`` both report reads
    and writes. Threads started meanwhile are not watched.
    """
    kind = BreakpointType(kind)
    # x86 stops after a data access, ARM before it; both stop before an execution
    after = kind != BreakpointType.EXECUTE and client.get_architecture() in (Architecture.X86_64, Architecture.I386)
    found: dict[int, Access] = {}
    hits, signals = 0, []
    with client.debug() as debugger:
        debugger.set_breakpoint(address, kind, size)
        deadline = time.monotonic() + seconds
        while hits < max_hits and time.monotonic() < deadline:
            event = debugger.wait_event(max(0.0, deadline - time.monotonic()))
            if event is None:
                break
            if event.code == SIGTRAP and event.address == address:
                context = debugger.get_thread_context(event.thread_id)
                access = found.setdefault(context.instruction_pointer, Access(context.instruction_pointer, None))
                access.hits += 1
                access.threads.add(event.thread_id)
                access.registers = context.registers
                hits += 1
            elif not event.is_virtual and len(signals) < 100:
                signals.append(signal_name(event.code))
            debugger.continue_event(event)
    try:
        from .code import disassemble, instruction_before
    except ImportError:  # without capstone, addresses only
        pass
    else:
        for pointer, access in found.items():
            if after:
                access.instruction = instruction_before(client, pointer)
            else:
                access.instruction = next(iter(disassemble(client, pointer, 1)), None)
            if access.instruction is not None:
                access.address = access.instruction.address
    return Trace(sorted(found.values(), key=lambda a: -a.hits), hits, signals, debugger.ended_threads)
