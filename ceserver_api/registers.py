"""Register layouts of CMD_GETTHREADCONTEXT.

The reply is the CONTEXT of ceserver's context.h: a uint32 size, a uint32 type
(same numbering as CMD_GETARCHITECTURE), then the kernel's own register
structure. Only x86_64 has been checked against a real server.
"""
from __future__ import annotations

import struct

from .data_classes import Architecture, ThreadContext
from .errors import ProtocolError

_LAYOUTS = {
    Architecture.X86_64: ("Q", (
        "r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs "
        "eflags rsp ss fs_base gs_base ds es fs gs").split()),
    Architecture.I386: ("I", (
        "ebx ecx edx esi edi ebp eax ds es fs gs orig_eax eip cs eflags esp ss").split()),
    Architecture.ARM: ("I", (
        "r0 r1 r2 r3 r4 r5 r6 r7 r8 r9 r10 r11 r12 sp lr pc cpsr orig_r0").split()),
    Architecture.ARM64: ("Q", [f"x{i}" for i in range(31)] + ["sp", "pc", "pstate"]),
}


def parse_context(raw: bytes) -> ThreadContext:
    kind = struct.unpack_from("<I", raw, 4)[0]
    try:
        architecture = Architecture(kind)
    except ValueError as exc:
        raise ProtocolError(f"Unknown context type: {kind}") from exc
    code, names = _LAYOUTS[architecture]
    layout = struct.Struct(f"<{len(names)}{code}")
    if len(raw) < 8 + layout.size:
        raise ProtocolError(f"Truncated {architecture.name} context: {len(raw)} bytes")
    return ThreadContext(architecture, dict(zip(names, layout.unpack_from(raw, 8))), raw)
