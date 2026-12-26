"""A ceserver stand-in that follows ceserver.c, for tests.

Message layouts are written here with ``struct``, on purpose without using
``ceserver_api.structs``: a mistake there must not cancel itself out. Upstream's
odd behaviours are kept, since the client has to cope with them.

Reference: cheat-engine/cheat-engine at ec45d5f47f92a239ba0bf51ec5d04a7509c3fd37.
"""
from __future__ import annotations

import socket
import struct
import threading
import time
import zlib

VERSION = struct.pack("<iB", 6, 23) + b"CHEATENGINE Network 2.3"
PAGE = 4096
READONLY, READWRITE, EXECUTE_READ, EXECUTE_READWRITE = 2, 4, 32, 64
PRIVATE, MAPPED = 0x20000, 0x40000


class Closed(Exception):
    pass


class FakeRegion:
    def __init__(self, base: int, data: bytes, protection: int = READWRITE, kind: int = PRIVATE,
                 readable: bool = True):
        assert base % PAGE == 0 and len(data) % PAGE == 0
        self.base, self.data = base, bytearray(data)
        self.protection, self.kind, self.readable = protection, kind, readable

    @property
    def end(self):
        return self.base + len(self.data)


class FakeProcess:
    def __init__(self, pid=1234, name=b"/usr/bin/game game", arch=1, regions=(), modules=(), threads=(1234,)):
        self.pid, self.name, self.arch = pid, name, arch
        self.regions = sorted(regions, key=lambda r: r.base)
        self.modules = list(modules)  # (base, part, size, file offset, name)
        self.threads = list(threads)

    def region_at(self, address):
        return next((r for r in self.regions if r.base <= address < r.end), None)

    def read(self, address: int, size: int) -> bytes:
        """Like process_vm_readv: stops at the first page it cannot read."""
        out = bytearray()
        while len(out) < size:
            region = self.region_at(address + len(out))
            if region is None or not region.readable:
                break
            offset = address + len(out) - region.base
            out += region.data[offset:offset + size - len(out)]
        return bytes(out)

    def write(self, address: int, data: bytes) -> int:
        done = 0
        while done < len(data):
            region = self.region_at(address + done)
            if region is None or region.protection not in (READWRITE, EXECUTE_READWRITE):
                break
            offset = address + done - region.base
            piece = data[done:done + len(region.data) - offset]
            region.data[offset:offset + len(piece)] = piece
            done += len(piece)
        return done


class FakeServer:
    """``with FakeServer([process]) as server: CEServerClient(port=server.port)``

    :param fragment: send replies in pieces of this many bytes.
    :param cut_after: close the connection after this many bytes sent.
    :param stall_on: never answer this command.
    """

    def __init__(self, processes=(), fragment: int | None = None, cut_after: int | None = None,
                 stall_on: int | None = None, version: bytes = VERSION):
        self.processes = {p.pid: p for p in processes}
        self.fragment, self.cut_after, self.stall_on = fragment, cut_after, stall_on
        self.version = version
        self.handles: dict[int, list] = {}  # handle -> [object, reference count]
        self.commands: list[int] = []  # every command received, in order
        self.options = {"optMSO": ["Memory search option", "0=a;1=b", "2", 2],
                        "optAWSO": ["Allocate memory without extension injection", "", "0", 1]}
        self.options_listed = False
        self.extension_available = True
        self.debug_events: list[tuple[int, int, bytes]] = []
        self.breakpoints: dict[int, tuple] = {}
        self.continued: list[tuple[int, int]] = []
        self.suspended: dict[int, int] = {}
        self.contexts_asked: list[int] = []
        self.files: dict[str, bytes] = {}
        self.debugger_closed_politely = False
        self.debugger_detached = threading.Event()
        self._lock = threading.Lock()
        self._sockets: list[socket.socket] = []
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]

    def __enter__(self):
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def __exit__(self, *_):
        # On Linux, closing alone does not wake a thread that is waiting on a socket
        for sock in (self._listener, *self._sockets):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # already closed, or never connected
            sock.close()

    def _accept(self):
        while True:
            try:
                sock, _ = self._listener.accept()
            except OSError:
                return
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._sockets.append(sock)
            threading.Thread(target=_Connection(self, sock).run, daemon=True).start()

    def new_handle(self, thing) -> int:
        for handle, entry in self.handles.items():
            if entry[0] is thing:
                entry[1] += 1
                return handle
        handle = max(self.handles, default=0) + 1
        self.handles[handle] = [thing, 1]
        return handle

    def process(self, handle: int) -> FakeProcess | None:
        entry = self.handles.get(handle)
        return entry[0] if entry and isinstance(entry[0], FakeProcess) else None


class _Connection:
    def __init__(self, server: FakeServer, sock: socket.socket):
        self.server, self.sock = server, sock
        self.sent = 0
        self.debugging: FakeProcess | None = None

    def recv(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            piece = self.sock.recv(size - len(data))
            if not piece:
                raise Closed
            data += piece
        return data

    def unpack(self, layout: str) -> tuple:
        return struct.unpack("<" + layout, self.recv(struct.calcsize("<" + layout)))

    def string16(self) -> str:
        return self.recv(self.unpack("H")[0]).decode()

    def send(self, data: bytes):
        server = self.server
        if server.cut_after is not None and self.sent + len(data) >= server.cut_after:
            self.sock.sendall(data[:server.cut_after - self.sent])
            self.sock.shutdown(socket.SHUT_RDWR)
            raise Closed
        self.sent += len(data)
        if not server.fragment:
            self.sock.sendall(data)
            return
        for start in range(0, len(data), server.fragment):
            self.sock.sendall(data[start:start + server.fragment])
            pause = time.perf_counter() + 0.0003
            while time.perf_counter() < pause:  # sleep() lasts 15 ms on Windows before 3.11
                time.sleep(0)

    def send_string16(self, text: str):
        data = text.encode()
        self.send(struct.pack("<H", len(data)) + data)

    def run(self):
        try:
            while True:
                command = self.recv(1)[0]
                self.server.commands.append(command)
                if command == self.server.stall_on:
                    time.sleep(30)
                handler = getattr(self, f"cmd_{command}", None)
                if handler:  # upstream ignores unknown commands without a word
                    if command == 13:  # waiting must not hold the others up
                        handler()
                    else:
                        with self.server._lock:
                            handler()
        except (Closed, OSError):
            if self.debugging is not None:
                self.server.debugger_detached.set()
        finally:
            self.sock.close()

    def cmd_0(self):  # GETVERSION
        self.send(self.server.version)

    def cmd_1(self):  # CLOSECONNECTION
        if self.debugging is not None:
            self.server.debugger_closed_politely = True  # upstream's thread hangs for good
            self.debugging = None
        raise Closed

    def cmd_3(self):  # OPENPROCESS
        process = self.server.processes.get(self.unpack("i")[0])
        self.send(struct.pack("<i", self.server.new_handle(process) if process else 0))

    def cmd_35(self):  # CREATETOOLHELP32SNAPSHOTEX
        flags, pid = self.unpack("II")
        process = self.server.processes.get(pid)
        if flags & 4:
            threads = process.threads if process else []
            self.send(struct.pack(f"<i{len(threads)}i", len(threads), *threads))
        elif flags & 8:
            out = b""
            for base, part, size, offset, name in (process.modules if process else ()):
                out += struct.pack("<iQiiIi", 1, base, part, size, offset, len(name)) + name
            self.send(out + struct.pack("<iQiiIi", 0, 2 ** 64 - 1, 77, 77, 77, 0))  # other fields: garbage
        else:
            self.send(struct.pack("<I", self.server.new_handle([iter(self.server.processes.values())])))

    def cmd_5(self):  # PROCESS32FIRST / NEXT
        entry = self.server.handles.get(self.unpack("I")[0])
        process = next(entry[0][0], None) if entry else None
        if process is None:
            self.send(struct.pack("<iii", 0, 0, 0))
        else:
            self.send(struct.pack("<iii", 1, process.pid, len(process.name)) + process.name)

    cmd_6 = cmd_5

    def cmd_7(self):  # CLOSEHANDLE
        handle = self.unpack("I")[0]
        if handle in self.server.handles:
            self.server.handles[handle][1] -= 1
            if self.server.handles[handle][1] <= 0:
                del self.server.handles[handle]
        self.send(struct.pack("<i", 1))

    def cmd_8(self):  # VIRTUALQUERYEX
        process = self.server.process(self.peek_handle("Q"))
        address = self.arguments[0] & ~0xFFF
        for region in process.regions if process else ():
            if region.end > address:
                if region.base <= address:
                    fields = (1, region.protection, region.kind, address, region.end - address)
                else:
                    fields = (1, 1, 0, address, region.base - address)
                self.send(struct.pack("<BIIQQ", *fields))
                return
        self.send(struct.pack("<BIIQQ", 0, 0, 12345, address, 6789))  # last two: garbage

    def peek_handle(self, rest: str) -> int:
        handle, *self.arguments = self.unpack("I" + rest)
        return handle

    def cmd_31(self):  # VIRTUALQUERYEXFULL
        process = self.server.process(self.peek_handle("B"))
        if process is None:
            return  # no reply at all
        self.send(struct.pack("<I", len(process.regions)))
        for region in process.regions:
            self.send(struct.pack("<QQII", region.base, len(region.data), region.protection, region.kind))

    def cmd_9(self):  # READPROCESSMEMORY
        process = self.server.process(self.peek_handle("QIB"))
        address, size, level = self.arguments
        data = process.read(address, size) if process else b""
        if level:
            packed = zlib.compress(data, level)
            self.send(struct.pack("<II", len(data), len(packed)) + packed)
        else:
            self.send(struct.pack("<i", len(data)) + data)

    def cmd_10(self):  # WRITEPROCESSMEMORY
        process = self.server.process(self.peek_handle("qi"))
        address, size = self.arguments
        data = self.recv(size)
        self.send(struct.pack("<i", process.write(address, data) if process else 0))

    def cmd_21(self):  # GETARCHITECTURE
        process = self.server.process(self.unpack("I")[0])
        self.send(bytes([process.arch if process else 255]))

    def cmd_33(self):  # GETABI
        self.send(b"\x01")

    def cmd_45(self):  # ISANDROID
        self.send(b"\x00")

    def cmd_19(self):  # GETTHREADCONTEXT
        process = self.server.process(self.peek_handle("I"))
        self.server.contexts_asked.append(self.arguments[0])  # upstream accepts any thread of the system
        if process is None:
            self.send(struct.pack("<I", 0))
            return
        context = struct.pack("<II27Q", 8 + 27 * 8 + 512, 1, *range(27)) + bytes(512)
        self.send(struct.pack("<II", 1, len(context)) + context)

    # Allocation
    def cmd_26(self):  # ALLOC
        process = self.server.process(self.peek_handle("QII"))
        preferred, size, protection = self.arguments
        if process is None or not (self.server.extension_available or self.server.options["optAWSO"][2] == "1"):
            self.send(struct.pack("<Q", 0))
            return
        base = preferred or max(r.end for r in process.regions) + 16 * PAGE
        region = FakeRegion(base, bytes(-(-size // PAGE) * PAGE), protection)
        process.regions = sorted([*process.regions, region], key=lambda r: r.base)
        self.send(struct.pack("<Q", base))

    def cmd_27(self):  # FREE
        process = self.server.process(self.peek_handle("QI"))
        region = process.region_at(self.arguments[0]) if process else None
        if region is None or not self.server.extension_available:
            self.send(struct.pack("<I", 0))
            return
        process.regions.remove(region)
        self.send(struct.pack("<I", 1))

    def cmd_36(self):  # CHANGEMEMORYPROTECTION
        process = self.server.process(self.peek_handle("QII"))
        address, size, protection = self.arguments
        region = process.region_at(address) if process else None
        old = region.protection if region else 0
        if region and self.server.extension_available:
            region.protection = protection
        self.send(struct.pack("<II", 0, old))  # 0 even when the extension is missing

    # Options
    def cmd_37(self):  # GETOPTIONS
        self.server.options_listed = True
        self.send(struct.pack("<H", len(self.server.options)))
        for name, (description, acceptable, value, kind) in self.server.options.items():
            for text in (name, "", description, acceptable, value):
                self.send_string16(text)
            self.send(struct.pack("<i", kind))

    def cmd_38(self):  # GETOPTIONVALUE
        name = self.string16()
        if name:
            known = self.server.options_listed and name in self.server.options
            self.send_string16(self.server.options[name][2] if known else "")

    def cmd_39(self):  # SETOPTIONVALUE, no reply
        name, value = self.string16(), self.string16()
        if self.server.options_listed and name in self.server.options:
            self.server.options[name][2] = value

    def cmd_52(self):  # GETFILE
        content = self.server.files.get(self.string16())
        self.send(struct.pack("<I", 0xFFFF_FFFF if content is None else len(content)) + (content or b""))

    # Debugger
    def cmd_11(self):  # STARTDEBUG
        process = self.server.process(self.unpack("I")[0])
        self.send(struct.pack("<i", 1 if process else 0))
        if process:
            self.debugging = process
            self.server.debug_events[:0] = [
                (-2, process.pid, bytes([0, 0, 4]) + bytes(5)),
                *((-1, tid, bytes(8)) for tid in process.threads),
                *((19, tid, bytes(8)) for tid in process.threads)]

    def cmd_13(self):  # WAITFORDEBUGEVENT
        _, timeout = self.unpack("Ii")
        assert timeout >= 0, "a negative timeout blocks the server"
        self.server.suspended.clear()  # as upstream does, by mistake
        end = time.monotonic() + timeout / 1000
        while not self.server.debug_events and time.monotonic() < end:
            time.sleep(0.002)
        if not self.server.debug_events:
            self.send(struct.pack("<i", 0))
            return
        code, tid, extra = self.server.debug_events[0]  # stays until continued
        self.send(struct.pack("<iiq", 1, code, tid) + extra)

    def cmd_14(self):  # CONTINUEFROMDEBUGEVENT
        _, tid, ignore = self.unpack("Iii")
        code, expected, _ = self.server.debug_events.pop(0)
        assert tid == expected
        self.server.continued.append((code, ignore))
        self.send(struct.pack("<i", 1))

    def cmd_15(self):  # SETBREAKPOINT
        _, tid, slot, address, kind, size = self.unpack("IiiQii")
        self.server.breakpoints[slot] = (tid, address, kind, size)
        self.send(struct.pack("<i", 1 if slot < 4 else 0))

    def cmd_16(self):  # REMOVEBREAKPOINT
        _, tid, slot, _ = self.unpack("IiII")
        assert tid == -1
        self.server.breakpoints.pop(slot, None)
        self.send(struct.pack("<i", 1))

    def cmd_17(self):  # SUSPENDTHREAD
        _, tid = self.unpack("Ii")
        self.server.suspended[tid] = self.server.suspended.get(tid, 0) + 1
        self.send(struct.pack("<i", self.server.suspended[tid]))

    def cmd_18(self):  # RESUMETHREAD
        _, tid = self.unpack("Ii")
        if not self.server.suspended.get(tid):
            self.send(struct.pack("<i", -1))
            return
        self.server.suspended[tid] -= 1
        self.send(struct.pack("<i", self.server.suspended[tid]))

    # AOBScan in native-api.c, including its blind spot at the end of pages
    def cmd_200(self):
        process = self.server.process(self.peek_handle("QQiii"))
        start, end, step, protection, size = self.arguments
        pattern, mask = self.recv(size), self.recv(size)
        length = mask.index(0)  # strlen; upstream reads out of bounds without a zero
        hits = []
        position = start
        while position < end:
            region = process.region_at(position)
            if region is None:
                break
            if region.protection & protection and region.readable:
                for page in range(position, region.end, PAGE):
                    buffer = process.read(page, PAGE) + b"\xAA" * length  # unrelated heap bytes
                    for i in range(0, PAGE, step):
                        if all(mask[k] == 0x3F or pattern[k] == buffer[i + k] for k in range(length)):
                            hits.append(page + i)
            position = region.end
        self.send(struct.pack("<i", len(hits)) + struct.pack(f"<{len(hits)}Q", *hits))
