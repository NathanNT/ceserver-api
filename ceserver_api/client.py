from __future__ import annotations

import logging
import socket
import struct
import threading
import zlib
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from typing import TYPE_CHECKING

from .commands import CeserverCommand as CE_CMD
from .data_classes import (
    ABI, Architecture, MemoryRegion, ModuleInfo, ProcessInfo, ThreadContext,
)
from .errors import (
    CEConnectionError, CETimeoutError, NotConnectedError, OpenProcessError,
    OperationFailedError, ProcessNotFoundError, ProtocolError,
)
from .port_help import TH32CS, MemoryType, PageProtection, RegionFlags
from .registers import parse_context
from .structs import (
    CeAllocInput, CeAllocOutput, CeChangeMemoryProtection, CeChangeMemoryProtectionOutput,
    CeCreateToolhelp32Snapshot, CeFreeInput, CeFreeOutput, CeGetThreadContextInput,
    CeModuleEntry, CeProcessEntry, CeReadProcessMemoryInput, CeVersion, CeVirtualQueryExInput,
    CeVirtualQueryExFullInput, CeVirtualQueryExOutput, CeWriteProcessMemoryInput,
    CeWriteProcessMemoryOutput,
)

if TYPE_CHECKING:
    from .debug import DebugSession
    from .scanner import AobScanResult, ValueScan

#: CESERVERVERSION of the sources this client was written against.
SUPPORTED_SERVER_VERSION = 6

# Largest single request. The server allocates the whole reply up front, so
# bigger reads and writes are split by the client.
MAX_TRANSFER = 4 * 1024 * 1024
# Requests sent back to back before reading replies. 22 bytes each: a batch
# always fits in the socket buffers, so neither side can block on the other.
PIPELINE_DEPTH = 256
# Sanity limits on lengths announced by the server.
MAX_NAME_LENGTH = 1024 * 1024
MAX_REGIONS = 10_000_000
MAX_THREADS = 10_000_000
MAX_PROCESSES = 1_000_000
MAX_MODULES = 1_000_000

_REGION_ENTRY = struct.Struct("<QQII")  # RegionInfo, see structs.py
_INT32 = struct.Struct("<i")
_UINT32 = struct.Struct("<I")


def split_process_name(raw: str) -> tuple[str, str]:
    """Split ceserver's ``"<exe path> <argv[0]>"`` into ``(path, short name)``.

    The separator is a plain space, and both halves may contain spaces, so the
    split is a heuristic: a cut where both halves name the same program wins,
    otherwise the first space is used. Never raises, whatever the input.
    """
    if not raw.strip():
        return "", ""
    marker = " (deleted) "
    if raw.endswith(" "):  # empty argv[0]
        path, argv0 = raw[:-1], ""
    elif marker in raw:
        path, argv0 = raw.split(marker, 1)
    else:
        path, _, argv0 = raw.partition(" ")
        if raw.startswith("/") and len(raw) <= 4096:  # each cut costs a comparison; ceserver sends 510 at most
            cut = raw.find(" ")
            while cut != -1:
                left, right = raw[:cut], raw[cut + 1:]
                if left == right or left.rsplit("/", 1)[-1] == right.rsplit("/", 1)[-1]:
                    path, argv0 = left, right
                    break
                cut = raw.find(" ", cut + 1)
    return path, _program_name(argv0) or _program_name(path) or raw.strip()


def _elf_extent(header: bytes) -> int:
    """Bytes of memory an ELF file takes once loaded, from its first bytes. 0 if they do not tell."""
    if len(header) < 64 or header[:4] != b"\x7fELF" or header[5] != 1:
        return 0
    if header[4] == 2:
        table, (entry, count) = struct.unpack_from("<Q", header, 32)[0], struct.unpack_from("<HH", header, 54)
        layout, address, size = "<IIQQQQQQ", 3, 6
    else:
        table, (entry, count) = struct.unpack_from("<I", header, 28)[0], struct.unpack_from("<HH", header, 42)
        layout, address, size = "<IIIIIIII", 2, 5
    if entry < struct.calcsize(layout) or table + entry * count > len(header):
        return 0
    segments = [struct.unpack_from(layout, header, table + entry * i) for i in range(count)]
    loaded = [(s[address], s[address] + s[size]) for s in segments if s[0] == 1 and s[size]]
    if not loaded:
        return 0
    extent = max(end for _, end in loaded) - min(start - start % 4096 for start, _ in loaded)
    return extent if extent < 2 ** 40 else 0


def _program_name(text: str) -> str:
    text = text.strip()
    if len(text) > 2 and text[1] == ":" and text[2] == "\\":  # Wine: C:\...\game.exe
        return text.rsplit("\\", 1)[-1]
    if text.startswith(("/", "./", "../")) or " " not in text:
        return text.rstrip("/").rsplit("/", 1)[-1]
    return text  # a title set by the program, e.g. "nginx: master process ..."


class CEServerClient:
    """Client for one ceserver connection.

    Methods may be called from several threads: each request and its reply are
    exchanged under a lock. If an exchange is interrupted (timeout,
    disconnection, malformed reply) the connection is closed, because the
    position in the byte stream is no longer known; call :meth:`connect` again.

    :param timeout: seconds without receiving any data before giving up.
    :param connect_timeout: seconds allowed to establish the connection.
    """

    def __init__(self, host: str = '127.0.0.1', port: int = 52736,
                 timeout: float = 10.0, connect_timeout: float = 5.0):
        self.log = logging.getLogger(__name__)
        self._sock: socket.socket | None = None
        self._lock = threading.RLock()
        self.host: str = host
        self.port: int = port
        self.timeout: float = timeout
        self.connect_timeout: float = connect_timeout
        self.pid: int | None = None
        self.handle: int | None = None
        #: CESERVERVERSION and version text, filled in by connect().
        self.server_version: int | None = None
        self.server_version_string: str | None = None
        self._version_reply = b""
        self._architecture: Architecture | None = None
        self._architecture_handle: int | None = None
        self._options_loaded = False

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.disconnect()

    # Transport Section
    @property
    def connected(self) -> bool:
        return self._sock is not None

    @contextmanager
    def _transaction(self, timeout: float | None = None) -> Iterator[None]:
        """Hold the connection for one request and its whole reply."""
        with self._lock:
            if self._sock is None:
                raise NotConnectedError("Not connected to ceserver: call connect() first")
            self._sock.settimeout(self.timeout if timeout is None else timeout)
            try:
                yield
            except TimeoutError as exc:
                self._abort()
                if isinstance(exc, CETimeoutError):
                    raise
                raise CETimeoutError(
                    f"No answer from {self.host}:{self.port} in time; connection closed") from exc
            except OSError as exc:
                self._abort()
                if isinstance(exc, CEConnectionError):
                    raise
                raise CEConnectionError(
                    f"Connection to {self.host}:{self.port} lost: {exc}") from exc
            except BaseException:  # including KeyboardInterrupt: the reply is half read
                self._abort()
                raise

    def _abort(self):
        """Drop the connection without a goodbye."""
        sock, self._sock = self._sock, None
        self.handle = None
        self._architecture = None
        self._options_loaded = False
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _send_command(self, command: CE_CMD, payload: bytes = b''):
        if self._sock is None:
            raise NotConnectedError("Not connected to ceserver: call connect() first")
        self._sock.sendall(command.to_bytes() + payload)

    def _recv_exact(self, size: int) -> bytes:
        """Read exactly *size* bytes. TCP may deliver them in any number of pieces."""
        buffer = bytearray(size)
        view = memoryview(buffer)
        received = 0
        while received < size:
            count = self._sock.recv_into(view[received:])
            if count == 0:
                raise CEConnectionError(
                    f"ceserver closed the connection ({received} of {size} bytes received)")
            received += count
        return bytes(buffer)

    def _recv_int32(self) -> int:
        return _INT32.unpack(self._recv_exact(4))[0]

    def _recv_uint32(self) -> int:
        return _UINT32.unpack(self._recv_exact(4))[0]

    def _recv_name(self, size: int) -> str:
        if not 0 <= size <= MAX_NAME_LENGTH:
            raise ProtocolError(f"Implausible name length: {size}")
        return self._recv_exact(size).decode("utf-8", errors="replace")

    # Connection Section
    def connect(self):
        with self._lock:
            if self._sock is not None:
                self.disconnect()
            try:
                self._sock = socket.create_connection((self.host, self.port), self.connect_timeout)
            except TimeoutError as exc:
                raise CETimeoutError(f"Timed out connecting to {self.host}:{self.port}") from exc
            except OSError as exc:
                raise CEConnectionError(f"Cannot connect to {self.host}:{self.port}: {exc}") from exc
            self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.log.info("Connected to ceserver in %s:%s", self.host, self.port)
            self.get_version()
            if self.server_version != SUPPORTED_SERVER_VERSION:
                self.log.warning(
                    "ceserver reports protocol version %s; this client was written for version %s "
                    "and other versions lay out some replies differently",
                    self.server_version, SUPPORTED_SERVER_VERSION)

    def get_version(self) -> str:
        with self._transaction():
            self._send_command(CE_CMD.CMD_GETVERSION)
            header = self._recv_exact(CeVersion.sizeof())
            version = CeVersion.parse(header)
            text = self._recv_exact(version.stringsize)
        self._version_reply = header + text
        self.server_version = version.version
        self.server_version_string = text.decode("utf-8", errors="replace")
        self.log.info("Server version: %s", self.server_version_string)
        return self.server_version_string

    def is_android(self) -> bool:
        with self._transaction():
            self._send_command(CE_CMD.CMD_ISANDROID)
            return bool(self._recv_exact(1)[0])

    def get_abi(self) -> ABI:
        with self._transaction():
            self._send_command(CE_CMD.CMD_GETABI)
            return ABI(1 if self._recv_exact(1)[0] else 0)

    def disconnect(self):
        """Close the process handle and the connection. Safe to call twice."""
        with self._lock:
            if self._sock is None:
                return
            try:
                self.close_process()
                self._sock.settimeout(self.timeout)
                self._send_command(CE_CMD.CMD_CLOSECONNECTION)
            except (CEConnectionError, CETimeoutError, OSError):
                pass  # already gone
            self._abort()
            self.log.info("Disconnected.")

    # Process Section
    def _create_snapshot(self, flags: TH32CS, pid: int):
        payload = CeCreateToolhelp32Snapshot.build({"dwFlags": flags, "th32ProcessID": pid})
        self._send_command(CE_CMD.CMD_CREATETOOLHELP32SNAPSHOTEX, payload)

    def enumerate_processes(self) -> list[ProcessInfo]:
        processes = []
        with self._lock:
            with self._transaction():
                self._create_snapshot(TH32CS.SNAPPROCESS, 0)
                snapshot_handle = self._recv_exact(4)
            command = CE_CMD.CMD_PROCESS32FIRST
            while True:
                with self._transaction():
                    self._send_command(command, snapshot_handle)
                    entry = CeProcessEntry.parse(self._recv_exact(CeProcessEntry.sizeof()))
                    raw_name = self._recv_name(entry.processnamesize)
                if not entry.result:
                    break
                path, name = split_process_name(raw_name)
                processes.append(ProcessInfo(entry.pid, name, raw_name, path))
                if len(processes) > MAX_PROCESSES:
                    self._abort()
                    raise ProtocolError("The process list does not end")
                command = CE_CMD.CMD_PROCESS32NEXT
            self.close_handle(snapshot_handle)
        return processes

    def _require_pid(self, pid: int | None = None) -> int:
        pid = self.pid if pid is None else pid
        if pid is None:
            raise OpenProcessError("No process selected: call open_process() or get_handle() first")
        return pid

    def _require_handle(self) -> int:
        if self._sock is None:
            raise NotConnectedError("Not connected to ceserver: call connect() first")
        if not self.handle:
            raise OpenProcessError("No process is open: call open_process() or get_handle() first")
        return self.handle

    def enumerate_modules(self) -> list[ModuleInfo]:
        """ELF modules of the selected process. A module may appear in several parts."""
        pid = self._require_pid()
        modules = []
        with self._transaction():
            self._create_snapshot(TH32CS.SNAPMODULE, pid)
            while True:
                if len(modules) > MAX_MODULES:
                    raise ProtocolError("The module list does not end")
                entry = CeModuleEntry.parse(self._recv_exact(CeModuleEntry.sizeof()))
                if not entry.result:
                    break
                path = self._recv_name(entry.modulenamesize)
                if path != "[vdso]":
                    modules.append(ModuleInfo(
                        entry.modulebase, entry.modulepart, entry.modulesize,
                        entry.modulefileoffset, path.split('/')[-1], path))
        if self.handle:
            self._measure_modules(modules)
        return modules

    def _measure_modules(self, modules: list[ModuleInfo]):
        """Correct sizes from the ELF headers in memory.

        ceserver reads them from the file, and is wrong for programs with a fixed
        address, or when it cannot open the file.
        """
        for module, header in zip(modules, self.read_many([(m.base, 1024) for m in modules])):
            module.size = max(module.size, _elf_extent(header or b""))

    def enumerate_threads(self, pid: int | None = None) -> list[int]:
        """Thread ids of the given process, or of the selected one."""
        pid = self._require_pid(pid)
        with self._transaction():
            self._create_snapshot(TH32CS.SNAPTHREAD, pid)
            count = self._recv_int32()
            if not 0 <= count <= MAX_THREADS:
                raise ProtocolError(f"Implausible thread count: {count}")
            return list(struct.unpack(f"<{count}i", self._recv_exact(4 * count)))

    def get_module_base(self, module_name: str) -> int | None:
        modules = self.enumerate_modules()
        for module in modules:
            if module_name in module.name:
                self.log.info("Module found: %#x - %s", module.base, module.name)
                return module.base
        return None

    def close_handle(self, handle: bytes | int):
        if isinstance(handle, int):
            handle = _UINT32.pack(handle)
        with self._transaction():
            self._send_command(CE_CMD.CMD_CLOSEHANDLE, handle)
            self._recv_exact(4)

    def get_handle(self, process_name: str):
        """Open the first process whose name contains *process_name*."""
        for process_info in self.enumerate_processes():
            if process_name in process_info.name:
                self.open_process(process_info.pid)
                self.log.info("Process found: %s - %s", process_info.pid, process_info.name)
                return
        raise ProcessNotFoundError(f"Process not found: {process_name!r}")

    def open_process(self, pid: int | None = None) -> int:
        """Open *pid* (default: ``self.pid``) and return the server's handle.

        ceserver only checks that the process exists. Lacking the rights to
        read its memory shows up later, as reads that return None.
        """
        pid = self._require_pid(pid)
        with self._lock:
            with self._transaction():
                self._send_command(CE_CMD.CMD_OPENPROCESS, pid.to_bytes(4, byteorder='little'))
                handle = self._recv_uint32()
            if not handle:
                raise OpenProcessError(f"ceserver could not open process {pid}")
            previous, self.pid, self.handle = self.handle, pid, handle
            self._architecture = None
            if previous:
                # Handles are reference counted, also when it is the same process.
                self.close_handle(previous)
        return handle

    def close_process(self):
        """Release the process handle, if any."""
        with self._lock:
            handle, self.handle = self.handle, None
            self._architecture = None
            if handle and self._sock is not None:
                self.close_handle(handle)

    def get_architecture(self) -> Architecture:
        """Architecture of the open process, which may differ from the server's own."""
        with self._lock:
            handle = self._require_handle()
            if self._architecture is None or self._architecture_handle != handle:
                with self._transaction():
                    self._send_command(CE_CMD.CMD_GETARCHITECTURE, _UINT32.pack(handle))
                    value = self._recv_exact(1)[0]
                if value not in list(Architecture):
                    raise OperationFailedError(f"Unknown architecture value {value} for this handle")
                self._architecture = Architecture(value)
                self._architecture_handle = handle
            return self._architecture

    @property
    def pointer_size(self) -> int:
        """4 or 8, from the architecture of the open process."""
        return self.get_architecture().pointer_size

    def read_module_file(self, module: str, max_size: int = 256 * 1024 * 1024) -> bytes:
        """Download the file of a loaded module (CMD_GETFILE), to read its symbols for instance.

        *module* is the exact name or path of an entry of :meth:`enumerate_modules`:
        ceserver would send any file it can read, this method does not.
        """
        paths = [m.path for m in self.enumerate_modules() if module in (m.name, m.path)]
        if not paths:
            raise OperationFailedError(f"No module is named exactly {module!r}")
        # The size only comes with the content: a connection of its own can be dropped
        with CEServerClient(self.host, self.port, self.timeout, self.connect_timeout) as connection:
            with connection._transaction():
                connection._send_command(CE_CMD.CMD_GETFILE, self._pack_string16(paths[0]))
                size = connection._recv_uint32()
                too_large = size != 0xFFFF_FFFF and size > max_size
                content = b"" if size == 0xFFFF_FFFF or too_large else connection._recv_exact(size)
            if too_large:
                connection._abort()
                raise OperationFailedError(f"{paths[0]} is too large: {size} bytes")
        if size == 0xFFFF_FFFF:
            raise OperationFailedError(f"ceserver cannot read {paths[0]}")
        return content

    # Region Section
    def enumerate_regions(self, flags: RegionFlags | int = RegionFlags.NONE,
                          timeout: float = 60.0) -> list[MemoryRegion]:
        """Every mapping of the process, in address order (CMD_VIRTUALQUERYEXFULL)."""
        payload = CeVirtualQueryExFullInput.build(
            {"handle": self._require_handle(), "flags": int(flags)})
        marker = self._version_reply
        with self._transaction(timeout):
            # On failure the server sends nothing at all. A version request sent
            # right behind tells the two cases apart without waiting for a timeout.
            self._send_command(CE_CMD.CMD_VIRTUALQUERYEXFULL,
                               payload + CE_CMD.CMD_GETVERSION.to_bytes())
            head = self._recv_exact(4)
            if head == marker[:4]:
                # Either the version reply, or that very number of regions.
                head += self._recv_exact(len(marker) - 4)
            failed = head == marker
            if not failed:
                count = _UINT32.unpack_from(head)[0]
                if count > MAX_REGIONS:
                    raise ProtocolError(f"Implausible region count: {count}")
                entries_size = count * _REGION_ENTRY.size
                data = head[4:]
                data += self._recv_exact(entries_size + len(marker) - len(data))
                if data[entries_size:] != marker:
                    raise ProtocolError("Unexpected data after the region list")
        if failed:
            raise OperationFailedError(
                "ceserver could not list the memory regions of this process "
                "(process gone, or not enough rights)")
        return [
            MemoryRegion(base, size, PageProtection(protection), MemoryType(kind))
            for base, size, protection, kind in
            _REGION_ENTRY.iter_unpack(data[:entries_size])
        ]

    def query_region(self, address: int) -> MemoryRegion | None:
        """The region at *address*, from its page to its end (CMD_VIRTUALQUERYEX).

        In a hole between two mappings, the result has ``is_mapped == False`` and
        spans the hole. Returns None past the last mapping.
        """
        payload = CeVirtualQueryExInput.build(
            {"handle": self._require_handle(), "baseaddress": address})
        with self._transaction():
            self._send_command(CE_CMD.CMD_VIRTUALQUERYEX, payload)
            reply = CeVirtualQueryExOutput.parse(self._recv_exact(CeVirtualQueryExOutput.sizeof()))
        if not reply.result:
            return None
        return MemoryRegion(reply.baseaddress, reply.size,
                            PageProtection(reply.protection), MemoryType(reply.type))

    # Read Section
    def _build_read(self, handle: int, address: int, size: int, compress: int) -> bytes:
        return CE_CMD.CMD_READPROCESSMEMORY.to_bytes() + CeReadProcessMemoryInput.build(
            {"handle": handle, "address": address, "size": size, "compress": compress})

    @staticmethod
    def _check_read(address: int, size: int, compress: int):
        if not 0 <= address < 2 ** 64:
            raise ValueError(f"Address out of range: {address:#x}")
        if size < 0:
            raise ValueError("Size cannot be negative")
        if not 0 <= compress <= 9:
            raise ValueError("compress must be between 0 (off) and 9")

    def _read_process_memory(self, address: int, size: int, compress: int = 0) -> bytes | None:
        """Read up to *size* bytes; stops at the first unreadable page.

        Returns None when nothing could be read, and fewer bytes than asked when
        only the beginning of the range is readable.
        """
        self._check_read(address, size, compress)
        handle = self._require_handle()
        parts = []
        done = 0
        while done < size:
            chunk = min(size - done, MAX_TRANSFER)
            with self._transaction():
                self._sock.sendall(self._build_read(handle, address + done, chunk, compress))
                value = self._recv_read_response(chunk, compress)
            if value is not None:
                parts.append(value)
                done += len(value)
            if value is None or len(value) < chunk:
                break
        return b"".join(parts) or None

    def _recv_read_response(self, requested: int, compress: int = 0) -> bytes | None:
        size = self._recv_int32()
        if not 0 <= size <= requested:
            raise ProtocolError(f"Server announced {size} bytes for a read of {requested}")
        if not compress:
            return self._recv_exact(size) if size else None
        # Compressed reply: uncompressed size, compressed size, zlib stream. The
        # stream is there even when nothing was read.
        compressed_size = self._recv_uint32()
        if compressed_size > requested + requested // 100 + 1024:
            raise ProtocolError(f"Implausible compressed size: {compressed_size}")
        data = self._recv_exact(compressed_size)
        try:
            inflater = zlib.decompressobj()
            value = inflater.decompress(data, size + 1)
        except zlib.error as exc:
            raise ProtocolError(f"Invalid compressed data: {exc}") from exc
        if len(value) != size:
            raise ProtocolError(f"Compressed reply holds {len(value)} bytes instead of {size}")
        return value or None

    def read_many(self, requests: Iterable[tuple[int, int]], compress: int = 0) -> list[bytes | None]:
        """Read many ``(address, size)`` ranges with few network round trips.

        Requests are sent in batches before their replies are read. Each result
        follows the rules of :meth:`read_bytes`.
        """
        requests = list(requests)
        for address, size in requests:
            self._check_read(address, size, compress)
            if size > MAX_TRANSFER:
                raise ValueError(f"read_many is limited to {MAX_TRANSFER} bytes per range")
        handle = self._require_handle()
        results: list[bytes | None] = []
        for start in range(0, len(requests), PIPELINE_DEPTH):
            batch = requests[start:start + PIPELINE_DEPTH]
            with self._transaction():
                self._sock.sendall(b"".join(
                    self._build_read(handle, address, size, compress) for address, size in batch))
                for _, size in batch:
                    results.append(self._recv_read_response(size, compress))
        return results

    def _read_scalar(self, address: int, fmt: str, compress: int):
        size = struct.calcsize(fmt)
        data = self._read_process_memory(address, size, compress)
        if data is None or len(data) < size:
            return None
        return struct.unpack(fmt, data)[0]

    def read_byte(self, address: int, compress: int = 0) -> int | None:
        return self._read_scalar(address, "<B", compress)

    def read_int16(self, address: int, compress: int = 0, signed: bool = True) -> int | None:
        return self._read_scalar(address, "<h" if signed else "<H", compress)

    def read_uint16(self, address: int, compress: int = 0) -> int | None:
        return self.read_int16(address, compress, False)

    def read_int32(self, address: int, compress: int = 0, signed: bool = True) -> int | None:
        return self._read_scalar(address, "<i" if signed else "<I", compress)

    def read_uint32(self, address: int, compress: int = 0) -> int | None:
        return self.read_int32(address, compress, False)

    def read_int64(self, address: int, compress: int = 0, signed: bool = True) -> int | None:
        return self._read_scalar(address, "<q" if signed else "<Q", compress)

    def read_uint64(self, address: int, compress: int = 0) -> int | None:
        return self.read_int64(address, compress, False)

    def read_float(self, address: int, compress: int = 0) -> float | None:
        return self._read_scalar(address, "<f", compress)

    def read_double(self, address: int, compress: int = 0) -> float | None:
        return self._read_scalar(address, "<d", compress)

    def read_bytes(self, address: int, length: int, compress: int = 0) -> bytes | None:
        """Read *length* bytes; fewer if the range runs into unreadable memory.

        :param compress: zlib level (1-9) used by the server for the reply, 0 for none.
        """
        return self._read_process_memory(address, length, compress)

    def read_str(self, address: int, length: int = 256, unicode: bool = False,
                 compress: int = 0) -> str | None:
        """Read a string of at most *length* bytes, up to its terminator.

        :param unicode: UTF-16 (little endian unless a byte order mark says
            otherwise) instead of UTF-8.
        """
        data = self.read_bytes(address, length, compress)
        if data is None:
            return None
        if not unicode:
            return data.split(b'\x00', 1)[0].decode("utf-8", errors="ignore")
        # The terminator is a whole 16-bit unit: "A" is 41 00, so a lone zero
        # byte is not the end of the string.
        end = next((i for i in range(0, len(data) - 1, 2) if data[i:i + 2] == b"\x00\x00"),
                   len(data) & ~1)
        data = data[:end]
        encoding = "utf-16-le"
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            encoding = "utf-16-le" if data[:2] == b"\xff\xfe" else "utf-16-be"
            data = data[2:]
        return data.decode(encoding, errors="ignore")

    def read_ptr(self, address: int, compress: int = 0) -> int | None:
        """Read a pointer of the target's own size (4 or 8 bytes).

        Returns None for values below 0x10000, which cannot be valid pointers.
        On ARM64 the top byte is cleared: Android stores a tag there.
        """
        architecture = self.get_architecture()
        if architecture.pointer_size == 4:
            ptr = self.read_uint32(address, compress)
        else:
            ptr = self.read_uint64(address, compress)
        if ptr is None:
            return None
        if architecture == Architecture.ARM64:
            ptr &= 0x00FF_FFFF_FFFF_FFFF
        MIN_ADDR = 0x10000
        return ptr if ptr >= MIN_ADDR else None

    def read_pointer_chain(self, base: int, offsets: list[int], compress: int = 0) -> int | None:
        """For each offset: ``addr = *(addr + offset)``, starting from *base*.

        The last offset is dereferenced too. For Cheat Engine's notation, where
        it is only added, use :meth:`resolve_pointer`.
        """
        addr = base
        for off in offsets:
            ptr = self.read_ptr(addr + off, compress)
            if ptr is None:
                return None
            addr = ptr
        return addr

    def resolve_pointer(self, base: int, offsets: Sequence[int]) -> int | None:
        """Resolve a Cheat Engine pointer: ``[[base] + offsets[0]] + offsets[1] ...``.

        Returns the final address, without reading what it holds. *offsets* are
        given from the base outwards. With no offsets, returns *base*.
        """
        addr = base
        for off in offsets:
            ptr = self.read_ptr(addr)
            if ptr is None:
                return None
            addr = ptr + off
        return addr

    # Write Section
    def _write_process_memory(self, address: int, size: int, value: bytes):
        if not 0 <= address < 2 ** 64:
            raise ValueError(f"Address out of range: {address:#x}")
        handle = self._require_handle()
        written = 0
        while True:
            chunk = value[written:written + MAX_TRANSFER]
            payload = CeWriteProcessMemoryInput.build(
                {"handle": handle, "address": address + written, "size": len(chunk)})
            with self._transaction():
                self._send_command(CE_CMD.CMD_WRITEPROCESSMEMORY, payload + chunk)
                response = self._recv_write_response()
            if response.written > 0:
                written += response.written
            if response.written < len(chunk) or written >= size:
                break
        response.written = written
        if written < size:
            self.log.warning("Partial write at %#x: %s of %s bytes", address, written, size)
        return response

    def _recv_write_response(self):
        return CeWriteProcessMemoryOutput.parse(
            self._recv_exact(CeWriteProcessMemoryOutput.sizeof()))

    def write_bytes(self, address: int, value: bytes, verify: bool = False):
        """Write *value*. The result's ``written`` is the count claimed by the server.

        ceserver can claim bytes it did not write when it falls back to ptrace.
        With ``verify=True`` the range is read back, and OperationFailedError is
        raised if it does not hold *value*.
        """
        value = bytes(value)
        response = self._write_process_memory(address, len(value), value)
        if verify and value and self.read_bytes(address, len(value)) != value:
            raise OperationFailedError(f"Write of {len(value)} bytes at {address:#x} did not take effect")
        return response

    def write_byte(self, address: int, value: bytes | int):
        if isinstance(value, int):
            value = value.to_bytes(1, byteorder='little', signed=value < 0)
        size = len(value)
        if size > 1:
            raise Exception("The value to send exceeds the size of a single byte")
        return self._write_process_memory(address, size, value)

    def _write_int(self, address: int, value: int, size: int, signed: bool):
        # to_bytes raises OverflowError when the value does not fit
        return self._write_process_memory(
            address, size, value.to_bytes(size, byteorder='little', signed=signed))

    def write_int16(self, address: int, value: int, signed=True):
        return self._write_int(address, value, 2, signed)

    def write_uint16(self, address: int, value: int):
        return self.write_int16(address, value, signed=False)

    def write_int32(self, address: int, value: int, signed=True):
        return self._write_int(address, value, 4, signed)

    def write_uint32(self, address: int, value: int):
        return self.write_int32(address, value, signed=False)

    def write_int64(self, address: int, value: int, signed=True):
        return self._write_int(address, value, 8, signed)

    def write_uint64(self, address: int, value: int):
        return self.write_int64(address, value, signed=False)

    def write_float(self, address: int, value: float):
        return self._write_process_memory(address, 4, struct.pack('<f', value))

    def write_double(self, address: int, value: float):
        return self._write_process_memory(address, 8, struct.pack('<d', value))

    def write_str(self, address: int, value: str, unicode=False, terminate: bool = False):
        """Write a string, as UTF-8 or (``unicode=True``) UTF-16 little endian.

        :param terminate: also write the terminating zero.
        """
        s_bytes = value.encode('utf-16-le' if unicode else 'utf-8')
        if terminate:
            s_bytes += b'\x00\x00' if unicode else b'\x00'
        return self._write_process_memory(address, len(s_bytes), s_bytes)

    # Memory Management Section
    def alloc(self, size: int, protection: PageProtection = PageProtection.READWRITE,
              preferred_base: int = 0, use_extension: bool | None = None,
              timeout: float = 60.0) -> int:
        """Allocate memory in the target and return its address.

        This makes a thread of the target run code: either ceserver loads its
        extension library into the process (its default), or, with
        ``use_extension=False``, it calls ``mmap`` through ptrace. The choice is
        a setting of the server and stays in force; None leaves it as it is.
        """
        if not 0 < size < 2 ** 31:
            raise ValueError("Size must be between 1 and 2**31 - 1")
        protection = _settable_protection(protection)
        payload = CeAllocInput.build({
            "hProcess": self._require_handle(), "preferedBase": preferred_base,
            "size": size, "windowsprotection": protection})
        if use_extension is not None:
            self.set_option_value("optAWSO", "0" if use_extension else "1")
        with self._transaction(timeout):
            self._send_command(CE_CMD.CMD_ALLOC, payload)
            address = CeAllocOutput.parse(self._recv_exact(CeAllocOutput.sizeof())).address
        # Failures are 0, or mmap's -1 (seen as 0xffffffff in a 32-bit target).
        if address == 0 or address >= 2 ** 64 - 4096 or address == 0xFFFF_FFFF:
            raise OperationFailedError(f"ceserver could not allocate {size} bytes")
        return address

    def free(self, address: int, size: int, timeout: float = 60.0):
        """Unmap memory obtained from :meth:`alloc`. Always needs ceserver's extension library."""
        if not 0 < size < 2 ** 31:
            raise ValueError("Size must be between 1 and 2**31 - 1")
        payload = CeFreeInput.build(
            {"hProcess": self._require_handle(), "address": address, "size": size})
        with self._transaction(timeout):
            self._send_command(CE_CMD.CMD_FREE, payload)
            result = CeFreeOutput.parse(self._recv_exact(CeFreeOutput.sizeof())).result
        if result != 1:
            raise OperationFailedError(f"ceserver could not free {address:#x}")

    def change_protection(self, address: int, size: int, protection: PageProtection,
                          timeout: float = 60.0) -> PageProtection:
        """Change the protection of whole pages and return the previous one.

        Needs ceserver's extension library. The server's status is 0 both for
        success and for a missing extension, so the result is checked by
        querying the region again.
        """
        protection = _settable_protection(protection)
        if not 0 < size < 2 ** 32:
            raise ValueError("Size must be between 1 and 2**32 - 1")
        before = self.query_region(address)
        if before is None or not before.is_mapped:
            raise OperationFailedError(f"No memory mapped at {address:#x}")
        payload = CeChangeMemoryProtection.build({
            "hProcess": self._require_handle(), "address": address,
            "size": size, "windowsprotection": protection})
        with self._transaction(timeout):
            self._send_command(CE_CMD.CMD_CHANGEMEMORYPROTECTION, payload)
            reply = CeChangeMemoryProtectionOutput.parse(
                self._recv_exact(CeChangeMemoryProtectionOutput.sizeof()))
        after = self.query_region(address)
        # maps shows --x like r-x, see PageProtection
        expected = PageProtection.EXECUTE_READ if protection == PageProtection.EXECUTE else protection
        if reply.result != 0 or after is None or after.protection != expected:
            raise OperationFailedError(f"ceserver could not change the protection at {address:#x}")
        return before.protection

    # Thread and Debug Section
    def get_thread_context(self, thread_id: int) -> ThreadContext:
        """Registers of a thread of the process, stopped for a moment if it is running."""
        # The server would attach to any thread of the system without checking
        if thread_id not in self.enumerate_threads():
            raise OperationFailedError(f"Process {self.pid} has no thread {thread_id}")
        payload = CeGetThreadContextInput.build(
            {"hProcess": self._require_handle(), "tid": thread_id})
        with self._transaction():
            self._send_command(CE_CMD.CMD_GETTHREADCONTEXT, payload)
            if not self._recv_uint32():
                context = None
            else:
                size = self._recv_uint32()
                if not 8 <= size <= 1024 * 1024:
                    raise ProtocolError(f"Implausible context size: {size}")
                context = self._recv_exact(size)
        if context is None:
            raise OperationFailedError(f"ceserver could not read the registers of thread {thread_id}")
        return parse_context(context)

    def debug(self) -> DebugSession:
        """Debug the open process: ``with client.debug() as session: ...``"""
        from .debug import DebugSession
        return DebugSession(self)

    # Scan Section
    def aob_scan(self, pattern: str | bytes, **options) -> AobScanResult:
        """Search memory for a byte pattern such as ``"4B 00 ?? 04"``.

        See :func:`ceserver_api.scanner.aob_scan` for the options.
        """
        from .scanner import aob_scan
        return aob_scan(self, pattern, **options)

    def value_scan(self, value_type: str, **options) -> ValueScan:
        """Start a typed value search, see :class:`ceserver_api.scanner.ValueScan`."""
        from .scanner import ValueScan
        return ValueScan(self, value_type, **options)

    # Options Section
    def _recv_string16(self) -> str:
        length = struct.unpack('<H', self._recv_exact(2))[0]
        return self._recv_exact(length).decode('utf-8', errors='replace')

    @staticmethod
    def _pack_string16(text: str) -> bytes:
        encoded = text.encode('utf-8')
        if not 0 < len(encoded) <= 0xFFFF:
            # The server gives no reply at all to an empty name.
            raise ValueError("Option names and values must hold 1 to 65535 bytes")
        return struct.pack('<H', len(encoded)) + encoded

    def get_options(self) -> list[dict]:
        options = []
        with self._transaction():
            self._send_command(CE_CMD.CMD_GETOPTIONS)
            for _ in range(struct.unpack('<H', self._recv_exact(2))[0]):
                options.append({
                    "name": self._recv_string16(),
                    "parent": self._recv_string16(),
                    "description": self._recv_string16(),
                    "acceptable_values": self._recv_string16(),
                    "current_value": self._recv_string16(),
                    "type": self._recv_uint32(),
                })
            self._options_loaded = True
        return options

    def _load_options(self):
        # The server only fills its option table when it is listed for the first
        # time; before that it finds no option by name.
        if not self._options_loaded:
            self.get_options()

    def get_option_value(self, option_name: str) -> str | None:
        payload = self._pack_string16(option_name)
        with self._lock:
            self._load_options()
            with self._transaction():
                self._send_command(CE_CMD.CMD_GETOPTIONVALUE, payload)
                result = self._recv_string16()
        return result if result else None

    def set_option_value(self, option_name: str, value: str):
        """Change a server option. It applies to every client; the server sends no reply."""
        payload = self._pack_string16(option_name) + self._pack_string16(value)
        with self._lock:
            self._load_options()
            with self._transaction():
                self._send_command(CE_CMD.CMD_SETOPTIONVALUE, payload)


def _settable_protection(protection: PageProtection | int) -> PageProtection:
    protection = PageProtection(protection)
    if protection not in (PageProtection.READONLY, PageProtection.READWRITE, PageProtection.EXECUTE,
                          PageProtection.EXECUTE_READ, PageProtection.EXECUTE_READWRITE):
        # ceserver silently turns anything else into PROT_NONE.
        raise ValueError(f"Unsupported protection: {protection!r}")
    return protection
