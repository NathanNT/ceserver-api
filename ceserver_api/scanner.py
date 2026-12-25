"""Memory searches: byte patterns, and typed values with refinement."""
from __future__ import annotations

import math
import struct
import sys
import time
from array import array
from bisect import bisect_right
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .commands import CeserverCommand as CE_CMD
from .data_classes import MemoryRegion
from .errors import OperationFailedError, ProtocolError
from .patterns import BytePattern
from .structs import CeAobScanInput

if TYPE_CHECKING:
    from .client import CEServerClient

PAGE = 4096  # block size used by AOBScan upstream, whatever the target's page size
CHUNK = 1024 * 1024
MAX_SERVER_PATTERN = 1024
# Above this size, a region is searched by the client when there is a time limit
SERVER_MAX_REGION = 256 * 1024 * 1024
SERVER_MAX_HITS = 5_000_000  # MAX_HIT_COUNT in native-api.h
# Protections sent to CMD_AOBSCAN: all of them but NOACCESS, which marks holes.
ANY_PROTECTION = 0x7E


@dataclass
class ScanStats:
    #: Bytes searched.
    scanned_bytes: int = 0
    #: Bytes of the selected regions that could not be read.
    unreadable_bytes: int = 0
    #: True when ``max_results`` was reached: there may be more matches.
    truncated: bool = False
    #: True when ``time_limit`` ran out before the end of the search.
    timed_out: bool = False

    @property
    def complete(self) -> bool:
        return not (self.truncated or self.timed_out)


class AobScanResult(list):
    """Addresses found, in increasing order. ``stats`` tells whether the search was complete."""

    def __init__(self, addresses, stats: ScanStats, method: str):
        super().__init__(addresses)
        self.stats = stats
        #: "server", "client", or "mixed" when some regions fell back to the client.
        self.method = method


def select_regions(client: CEServerClient, start: int = 0, end: int | None = None,
                   writable: bool | None = None, executable: bool | None = None,
                   shared: bool | None = None) -> list[MemoryRegion]:
    """Mapped regions overlapping ``[start, end)`` that match the given criteria."""
    return [
        region for region in client.enumerate_regions()
        if region.end > start and (end is None or region.base < end)
        and (writable is None or region.writable == writable)
        and (executable is None or region.executable == executable)
        and (shared is None or region.shared == shared)
    ]


class _Deadline:
    def __init__(self, seconds: float | None, stats: ScanStats):
        self._end = None if seconds is None else time.monotonic() + seconds
        self._stats = stats

    def passed(self) -> bool:
        if self._end is not None and time.monotonic() >= self._end:
            self._stats.timed_out = True
        return self._stats.timed_out


def _iter_memory(client: CEServerClient, regions: Sequence[MemoryRegion], start: int, end: int,
                 overlap: int, compress: int, stats: ScanStats,
                 deadline: _Deadline) -> Iterator[tuple[int, bytes]]:
    """Yield ``(address, data)`` blocks covering *regions*.

    Each block starts with the last *overlap* bytes of the previous one when both
    are contiguous, so that a match across the cut is seen once and only once.

    A region is given up at the first block that starts with an unreadable page:
    huge reserved ranges without access rights would otherwise take forever.
    """
    tail, tail_end = b"", -1
    for region in regions:
        position, stop = max(region.base, start), min(region.end, end)
        while position < stop:
            if deadline.passed():
                return
            size = min(CHUNK, stop - position)
            data = client.read_bytes(position, size, compress)
            if data is None:
                stats.unreadable_bytes += stop - position
                break
            stats.scanned_bytes += len(data)
            stats.unreadable_bytes += size - len(data)
            if tail_end != position:
                tail = b""
            block = tail + data
            yield position - len(tail), block
            tail = block[-overlap:] if overlap else b""
            tail_end = position + len(data)
            position += size


# Byte patterns

def aob_scan(client: CEServerClient, pattern: str | bytes | BytePattern, *,
             start: int = 0, end: int | None = None,
             writable: bool | None = None, executable: bool | None = None,
             method: str = "auto", alignment: int = 1, max_results: int | None = None,
             time_limit: float | None = None, server_timeout: float = 300.0,
             compress: int = 0) -> AobScanResult:
    """Find every occurrence of a byte pattern in the open process.

    :param pattern: see :class:`~ceserver_api.patterns.BytePattern`.
    :param start: lowest address of a match.
    :param end: matches must end at or before this address.
    :param writable: True or False to keep only regions that are, or are not, writable.
    :param executable: same for executable regions.
    :param method: ``"server"`` uses CMD_AOBSCAN, plus small reads around page
        limits since the server misses matches that cross them. ``"client"``
        downloads the regions and searches locally. Both find the same matches.
        ``"auto"`` picks the server when it can handle the pattern.
    :param alignment: keep addresses that are a multiple of this value.
    :param max_results: stop after this many matches.
    :param time_limit: stop after about this many seconds. A region being
        searched by the server is finished first, so regions above 256 MiB are
        then searched by the client.
    :param server_timeout: longest wait for the server to search one region.
    :param compress: zlib level for downloads, 0 for none.
    """
    if not isinstance(pattern, BytePattern):
        pattern = BytePattern(pattern)
    if alignment < 1:
        raise ValueError("alignment must be at least 1")
    if max_results is not None and max_results < 1:
        raise ValueError("max_results must be at least 1")
    if method not in ("auto", "server", "client"):
        raise ValueError(f"Unknown scan method: {method!r}")

    # A server that does not know CMD_AOBSCAN takes the bytes of the request for
    # commands. It was only checked for protocol version 6.
    obstacle = None
    if (client.server_version or 0) < 6:
        obstacle = "it was only checked for protocol version 6 and later"
    elif pattern.has_nibbles:
        obstacle = "half-byte wildcards are not supported by ceserver"
    elif len(pattern) > MAX_SERVER_PATTERN:
        obstacle = f"patterns are limited to {MAX_SERVER_PATTERN} bytes"
    elif PAGE % alignment:
        obstacle = "the alignment must be a power of two up to 4096"
    if method == "server" and obstacle:
        raise ValueError(f"Cannot search on the server: {obstacle}")
    use_server = method == "server" or (method == "auto" and obstacle is None)

    limit = 2 ** 64 if end is None else end
    regions = select_regions(client, start, end, writable, executable)
    stats = ScanStats()
    deadline = _Deadline(time_limit, stats)
    if use_server:
        largest = None if time_limit is None else SERVER_MAX_REGION
        found, fallback_used = _aob_server(client, pattern, regions, start, limit, alignment,
                                           max_results, server_timeout, largest, stats, deadline)
        used = "mixed" if fallback_used else "server"
    else:
        found = _aob_client(client, pattern, regions, start, limit, alignment, max_results,
                            compress, stats, deadline)
        used = "client"
    found.sort()
    if max_results is not None and len(found) > max_results:
        del found[max_results:]
        stats.truncated = True
    return AobScanResult(found, stats, used)


def _aob_client(client, pattern, regions, start, end, alignment, max_results, compress,
                stats, deadline) -> list[int]:
    found: list[int] = []
    for base, block in _iter_memory(client, regions, start, end, len(pattern) - 1, compress,
                                    stats, deadline):
        for offset in pattern.find_all(block):
            if (base + offset) % alignment == 0:
                found.append(base + offset)
                # One more than asked, to know whether the result is complete.
                if max_results is not None and len(found) > max_results:
                    return found
    return found


def _aob_server(client, pattern, regions, start, end, alignment, max_results, server_timeout,
                largest, stats, deadline) -> tuple[list[int], bool]:
    length = len(pattern)
    found: list[int] = []
    fallback_used = False
    # The server skips what it cannot read without saying so
    readable = client.read_many([(max(region.base, start), 1) for region in regions])
    for index, region in enumerate(regions):
        if deadline.passed():
            break
        low, high = max(region.base, start), min(region.end, end)
        if readable[index] is None:
            stats.unreadable_bytes += high - low
            continue
        follower = regions[index + 1] if index + 1 < len(regions) else None
        joined = follower is not None and follower.base == region.end
        # The scan starts on a page and always runs to the end of the region.
        first_page = low - low % PAGE
        if largest is not None and region.end - first_page > largest:
            hits = None
        else:
            hits = _server_request(client, pattern, first_page, region.end, alignment, server_timeout)
        if hits is None or len(hits) >= SERVER_MAX_HITS:
            # Region gone or too large, or more hits than the server can report.
            fallback_used = True
            hits = _aob_client(client, pattern, [region], low, high, alignment, max_results, 0,
                               stats, deadline)
            if joined:
                hits += _across_pages(client, pattern, max(low, high - PAGE), high,
                                      min(follower.end, end), alignment, deadline)
        else:
            stats.scanned_bytes += high - low
            # Beyond the end of a page the server compares unrelated bytes, so
            # matches there are looked for separately.
            hits = [a for a in hits if a % PAGE + length <= PAGE and low <= a and a + length <= high]
            hits += _across_pages(client, pattern, low, high,
                                  min(follower.end, end) if joined else high, alignment, deadline)
        found += hits
        if max_results is not None and len(found) > max_results:
            break
    # A region that fell back may repeat a match reported across its start.
    return list(dict.fromkeys(found)), fallback_used


def _server_request(client, pattern, start, end, alignment, timeout) -> array | None:
    buffers = pattern.server_buffers()
    payload = CeAobScanInput.build({
        "hProcess": client._require_handle(), "start": start, "end": end, "inc": alignment,
        "protection": ANY_PROTECTION, "scansize": len(buffers) // 2})
    with client._transaction(max(timeout, client.timeout)):
        client._send_command(CE_CMD.CMD_AOBSCAN, payload + buffers)
        count = client._recv_int32()
        if count == -1:
            return None
        if not 0 <= count <= SERVER_MAX_HITS:
            raise ProtocolError(f"Implausible hit count: {count}")
        return _little_endian_array("Q", client._recv_exact(8 * count))


def _across_pages(client, pattern, low, high, reachable, alignment, deadline) -> list[int]:
    """Matches that start in ``[low, high)`` and cross a multiple of PAGE."""
    margin = len(pattern) - 1
    found: list[int] = []
    if not margin:
        return found
    limit = low - low % PAGE + PAGE
    while limit < reachable and limit <= high and not deadline.passed():
        windows = []
        while limit < reachable and limit <= high and len(windows) < 256:
            begin = max(limit - margin, low)
            windows.append((begin, min(limit + margin, reachable) - begin))
            limit += PAGE
        blocks = client.read_many(windows)
        for (begin, _), block in zip(windows, blocks):
            if block:
                # A window holds less than one pattern on each side of the limit,
                # so any match in it does cross.
                found += [begin + offset for offset in pattern.find_all(block)
                          if (begin + offset) % alignment == 0]
        if not any(blocks):
            break  # reserved range without access rights
    return found


# Typed values

@dataclass(frozen=True)
class ValueType:
    name: str
    code: str  # same letter for struct and array

    @property
    def size(self) -> int:
        return struct.calcsize("<" + self.code)

    @property
    def is_float(self) -> bool:
        return self.code in "fd"

    def pack(self, value) -> bytes:
        return struct.pack("<" + self.code, value)

    def unpack(self, data: bytes):
        return struct.unpack("<" + self.code, data)[0]


VALUE_TYPES = {t.name: t for t in (
    ValueType("int8", "b"), ValueType("uint8", "B"), ValueType("int16", "h"), ValueType("uint16", "H"),
    ValueType("int32", "i"), ValueType("uint32", "I"), ValueType("int64", "q"), ValueType("uint64", "Q"),
    ValueType("float", "f"), ValueType("double", "d"))}

FIRST_OPERATORS = ("eq", "gt", "lt", "between")
NEXT_OPERATORS = FIRST_OPERATORS + ("ne", "changed", "unchanged", "increased", "decreased")


def _little_endian_array(code: str, data: bytes) -> array:
    values = array(code)
    values.frombytes(data)
    if sys.byteorder == "big":
        values.byteswap()
    return values


class ValueScan:
    """Search for a typed value, then narrow the matches down.

    ::

        scan = client.value_scan("int32", writable=True)
        scan.first("eq", 100)
        ...                       # the value changes in the program
        scan.next("eq", 95)       # or scan.next("decreased")
        scan.results()

    Only addresses that match are kept, so there is no "unknown initial value"
    search. When :attr:`truncated` is true, ``max_results`` was reached and later
    matches are missing: use a narrower condition or region.

    :param value_type: a key of ``VALUE_TYPES``: int8 ... uint64, float, double.
    :param alignment: addresses must be multiples of this; default, the type's size.
    """

    def __init__(self, client: CEServerClient, value_type: str, *, alignment: int | None = None,
                 start: int = 0, end: int | None = None, writable: bool | None = None,
                 executable: bool | None = None, max_results: int = 1_000_000,
                 time_limit: float | None = None, compress: int = 0):
        if value_type not in VALUE_TYPES:
            raise ValueError(f"Unknown value type {value_type!r}; expected one of {', '.join(VALUE_TYPES)}")
        self.client = client
        self.type = VALUE_TYPES[value_type]
        self.alignment = self.type.size if alignment is None else alignment
        if self.alignment < 1 or self.alignment & (self.alignment - 1):
            raise ValueError("alignment must be a power of two")
        if max_results < 1:
            raise ValueError("max_results must be at least 1")
        self._filters = {"start": start, "end": end, "writable": writable, "executable": executable}
        self.max_results = max_results
        self.time_limit = time_limit
        self.compress = compress
        self.stats = ScanStats()
        self._addresses = array("Q")
        self._values = array(self.type.code)
        self._started = False

    def __len__(self) -> int:
        return len(self._addresses)

    @property
    def truncated(self) -> bool:
        return self.stats.truncated

    def results(self, offset: int = 0, limit: int | None = None) -> list[tuple[int, int | float]]:
        """``(address, value)`` pairs, with the value seen by the last scan."""
        stop = None if limit is None else offset + limit
        return list(zip(self._addresses[offset:stop], self._values[offset:stop]))

    def _bounds(self, operator: str, value, value2):
        """Turn a comparison into an inclusive range, or None if nothing can match."""
        if value is None or (operator == "between" and value2 is None):
            raise ValueError(f"The {operator!r} operator needs a value" +
                             (" and an upper limit" if operator == "between" else ""))
        for number in (value, value2):
            if number is not None and (isinstance(number, bool) or not isinstance(number, (int, float))
                                       or number != number):
                raise ValueError(f"Not a number: {number!r}")
        if self.type.is_float:
            lowest, highest = -math.inf, math.inf
            if operator in ("eq", "ne") and self.type.code == "f" and math.isfinite(value):
                # 3.14 is not a float32: compare with the float32 a program would store
                try:
                    value = self.type.unpack(self.type.pack(value))
                except OverflowError:
                    raise ValueError(f"{value} does not fit in a float") from None
        else:
            bits = 8 * self.type.size
            signed = self.type.code.islower()
            lowest = -(1 << bits - 1) if signed else 0
            highest = (1 << bits - signed) - 1
            for number in (value, value2):
                if number is not None and not isinstance(number, int):
                    raise ValueError(f"{self.type.name} needs whole numbers, not {number!r}")
            if operator in ("eq", "ne") and not lowest <= value <= highest:
                raise ValueError(f"{value} does not fit in {self.type.name}")
        if operator in ("eq", "ne"):
            return value, value
        if operator == "between":
            if value > value2:
                raise ValueError("The lower limit is above the upper limit")
            return value, value2
        if operator == "gt":
            return (math.nextafter(value, math.inf) if self.type.is_float else value + 1), highest
        return lowest, (math.nextafter(value, -math.inf) if self.type.is_float else value - 1)

    def first(self, operator: str, value, value2=None) -> int:
        """Search the memory; returns the number of matches.

        :param operator: ``eq``, ``gt``, ``lt`` or ``between`` (limits included).
        """
        if operator not in FIRST_OPERATORS:
            raise ValueError(f"First scan operator must be one of {', '.join(FIRST_OPERATORS)}")
        low, high = self._bounds(operator, value, value2)
        size = self.type.size
        self.stats = stats = ScanStats()
        regions = select_regions(self.client, **self._filters)
        end = 2 ** 64 if self._filters["end"] is None else self._filters["end"]
        addresses, values = array("Q"), array(self.type.code)
        for base, block in _iter_memory(self.client, regions, self._filters["start"], end, size - 1,
                                        self.compress, stats, _Deadline(self.time_limit, stats)):
            for address, found in self._search_block(base, block, low, high):
                if len(addresses) >= self.max_results:
                    stats.truncated = True
                    break
                addresses.append(address)
                values.append(found)
            if stats.truncated:
                break
        self._addresses, self._values, self._started = addresses, values, True
        return len(addresses)

    def _search_block(self, base: int, block: bytes, low, high):
        size, alignment = self.type.size, self.alignment
        if low == high and low != 0:  # 0.0 == -0.0, but their bytes differ
            needle = self.type.pack(low)
            position = block.find(needle)
            while position != -1:
                if (base + position) % alignment == 0:
                    yield base + position, low
                position = block.find(needle, position + 1)
            return
        hits = []
        step = min(alignment, size)
        for shift in range(-base % step, size, step):
            usable = (len(block) - shift) // size * size
            if usable <= 0:
                continue
            values = _little_endian_array(self.type.code, block[shift:shift + usable])
            hits += [(base + shift + index * size, v) for index, v in enumerate(values) if low <= v <= high]
        if alignment > size:
            hits = [hit for hit in hits if hit[0] % alignment == 0]
        elif step < size:
            hits.sort(key=lambda hit: hit[0])
        yield from hits

    def next(self, operator: str, value=None, value2=None) -> int:
        """Keep the matches that satisfy a new condition; returns how many are left.

        :param operator: those of :meth:`first`, ``ne``, or a comparison with the
            previous scan: ``changed``, ``unchanged``, ``increased``, ``decreased``.
        """
        if not self._started:
            raise ValueError("Call first() before next()")
        if operator not in NEXT_OPERATORS:
            raise ValueError(f"Next scan operator must be one of {', '.join(NEXT_OPERATORS)}")
        if operator in FIRST_OPERATORS or operator == "ne":
            low, high = self._bounds(operator, value, value2)
            if operator == "ne":
                def keep(old, new): return new != low
            else:
                def keep(old, new): return low <= new <= high
        else:
            keep = {
                "changed": lambda old, new: new != old,
                "unchanged": lambda old, new: new == old,
                "increased": lambda old, new: new > old,
                "decreased": lambda old, new: new < old,
            }[operator]
        current = self._read_current()
        if len(self._addresses) and not any(v is not None for v in current):
            # Distinguish "no match left" from "nothing can be read any more".
            if self.client.query_region(self._addresses[0]) is None:
                raise OperationFailedError("The memory of the process can no longer be read")
        addresses, values = array("Q"), array(self.type.code)
        for address, old, new in zip(self._addresses, self._values, current):
            if new is not None and keep(old, new):
                addresses.append(address)
                values.append(new)
        self._addresses, self._values = addresses, values
        return len(addresses)

    def refresh(self) -> list[tuple[int, int | float | None]]:
        """Current values of the matches, without filtering. None if unreadable."""
        return list(zip(self._addresses, self._read_current()))

    def _read_current(self) -> list:
        """Read every match again, grouping neighbours into one request."""
        addresses, size = self._addresses, self.type.size
        blocks: list[tuple[int, int]] = []
        for address in addresses:
            if blocks:
                begin, length = blocks[-1]
                if address <= begin + length + 256 and address + size - begin <= 65536:
                    blocks[-1] = (begin, max(length, address + size - begin))
                    continue
            blocks.append((address, size))
        contents = self.client.read_many(blocks, self.compress)
        if not any(contents):
            return [None] * len(addresses)
        starts = [begin for begin, _ in blocks]
        unpack = struct.Struct("<" + self.type.code).unpack_from
        current: list = []
        missing: list[int] = []
        for index, address in enumerate(addresses):
            block = bisect_right(starts, address) - 1
            offset = address - starts[block]
            data = contents[block]
            if data is not None and offset + size <= len(data):
                current.append(unpack(data, offset)[0])
            else:
                current.append(None)
                if offset:  # otherwise this very address was just tried
                    missing.append(index)
        # A hole in the middle of a block hides what follows it
        for index, data in zip(missing, self.client.read_many([(addresses[i], size) for i in missing])):
            if data is not None and len(data) == size:
                current[index] = unpack(data)[0]
        return current
