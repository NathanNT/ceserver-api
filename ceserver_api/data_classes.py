from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

from .port_help import MemoryType, PageProtection


@dataclass
class ProcessInfo:
    pid: int
    #: Short name: the Android package name, or the program's base name.
    name: str
    #: The text sent by ceserver: the executable path, a space, then ``argv[0]``.
    raw_name: str = ""
    #: The executable path, as resolved by the server from ``/proc/<pid>/exe``.
    path: str = ""


@dataclass
class ModuleInfo:
    base: int
    part: int
    size: int
    file_offset: int
    name: str
    #: Full path as reported by the server.
    path: str = ""

    @property
    def end(self) -> int:
        return self.base + self.size


@dataclass(frozen=True)
class MemoryRegion:
    base: int
    size: int
    protection: PageProtection
    type: MemoryType

    @property
    def end(self) -> int:
        return self.base + self.size

    @property
    def is_mapped(self) -> bool:
        """False for a hole between two mappings, as ``query_region`` may return."""
        return self.protection != PageProtection.NOACCESS

    @property
    def writable(self) -> bool:
        return bool(self.protection & (
            PageProtection.READWRITE | PageProtection.WRITECOPY | PageProtection.EXECUTE_READWRITE))

    @property
    def executable(self) -> bool:
        return bool(self.protection & (
            PageProtection.EXECUTE | PageProtection.EXECUTE_READ | PageProtection.EXECUTE_READWRITE))

    @property
    def shared(self) -> bool:
        return self.type == MemoryType.MAPPED


class Architecture(IntEnum):
    """Values of CMD_GETARCHITECTURE."""
    I386 = 0
    X86_64 = 1
    ARM = 2
    ARM64 = 3

    @property
    def pointer_size(self) -> int:
        return 8 if self in (Architecture.X86_64, Architecture.ARM64) else 4


class ABI(IntEnum):
    """Values of CMD_GETABI."""
    WINDOWS = 0
    SYSTEM_V = 1


@dataclass(frozen=True)
class DebugEvent:
    """One event from ``CMD_WAITFORDEBUGEVENT``.

    ``code`` is a Linux signal number, or a negative "virtual" code:
    ``CREATE_PROCESS`` or ``CREATE_THREAD``.
    """
    CREATE_THREAD = -1
    CREATE_PROCESS = -2

    code: int
    thread_id: int
    #: For SIGTRAP: address of the breakpoint that fired (1 = single step, 0 = unknown).
    address: int = 0
    max_breakpoints: int = 0
    max_watchpoints: int = 0
    max_shared_breakpoints: int = 0

    @property
    def is_virtual(self) -> bool:
        return self.code < 0


@dataclass(frozen=True)
class ThreadContext:
    architecture: Architecture
    #: Register name -> value. Empty when the layout is not known.
    registers: dict[str, int] = field(default_factory=dict)
    raw: bytes = b""

    @property
    def instruction_pointer(self) -> int | None:
        for name in ("rip", "eip", "pc"):
            if name in self.registers:
                return self.registers[name]
        return None
