"""Searches kept on disk, for large processes and unknown values. Needs numpy.

:class:`~ceserver_api.scanner.ValueScan` holds its matches in memory and only
knows values given in advance. :class:`Search` reads the process block by block
and writes what it keeps to a directory, so it can start from an unknown value,
stop half-way, and be opened again later.
"""
from __future__ import annotations

import json
import os
import shutil
import time
import zlib
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

try:
    import numpy as np
except ImportError as exc:
    raise ImportError("This part of ceserver-api needs its 'tools' extra: numpy is missing") from exc

from .errors import OperationFailedError
from .scanner import FIRST_OPERATORS, VALUE_TYPES, ScanStats, select_regions, value_range

if TYPE_CHECKING:
    from .client import CEServerClient

BLOCK = 256 * 1024
BATCH = 16  # blocks read at once: 4 MiB
COMPARISONS = ("changed", "unchanged", "increased", "decreased", "increased_by", "decreased_by")
FORMAT = 1
# Never fill the disk: a step stops, and can be resumed, when less than this is free
DISK_RESERVE = 1024 ** 3
DTYPES = {code: np.dtype("<" + name) for code, name in {
    "b": "i1", "B": "u1", "h": "i2", "H": "u2", "i": "i4", "I": "u4", "q": "i8", "Q": "u8", "f": "f4",
    "d": "f8"}.items()}

DENSE, SPARSE, FULL, ZERO = range(4)
#: One entry per block. ``kind`` says what ``offset`` points to:
#: DENSE memory + bitmap, SPARSE slot numbers + values, FULL memory (every slot
#: matches), ZERO nothing (every slot matches and holds zero).
INDEX = np.dtype([("base", "<u8"), ("slots", "<u4"), ("count", "<u4"), ("kind", "u1"), ("offset", "<u8")])


def readable_spans(client: CEServerClient, *, start: int = 0, end: int | None = None,
                   writable: bool | None = True, executable: bool | None = None,
                   shared: bool | None = None) -> tuple[list[tuple[int, int]], int]:
    """``(start, end)`` of the selected regions, and the bytes left out as unreadable.

    A region is left out when its first page cannot be read.
    """
    regions = select_regions(client, start, end, writable, executable, shared)
    spans, unreadable = [], 0
    limits = [(max(r.base, start), r.end if end is None else min(r.end, end)) for r in regions]
    for (low, high), probe in zip(limits, client.read_many([(low, 1) for low, _ in limits])):
        if probe is None:
            unreadable += high - low
        else:
            spans.append((low, high))
    if unreadable and not spans:
        raise OperationFailedError("None of the selected memory can be read: ceserver may lack the rights to this process")
    return spans, unreadable


def _batches(spans: Iterable[tuple[int, int]], extra: int = 0) -> Iterator[list[tuple[int, int]]]:
    """``(address, size)`` blocks covering *spans*, a few at a time: a span may be huge.

    Each block reaches *extra* bytes into the next one.
    """
    batch = []
    for low, high in spans:
        for base in range(low, high, BLOCK):
            batch.append((base, min(BLOCK + extra, high - base)))
            if len(batch) == BATCH:
                yield batch
                batch = []
    if batch:
        yield batch


class _Plan:
    """The blocks of a first step, computed when needed: ``plan[i]`` is an empty index entry."""

    def __init__(self, spans: np.ndarray, alignment: int):
        self.spans, self.alignment = spans, alignment
        self.per_block = BLOCK // alignment
        self.ends = np.cumsum((spans["slots"] + self.per_block - 1) // self.per_block)

    def __len__(self) -> int:
        return int(self.ends[-1]) if len(self.ends) else 0

    def __getitem__(self, i):
        if isinstance(i, slice):
            return [self[j] for j in range(*i.indices(len(self)))]
        span = int(np.searchsorted(self.ends, i, "right"))
        done = (i - (int(self.ends[span - 1]) if span else 0)) * self.per_block
        slots = min(self.per_block, int(self.spans[span]["slots"]) - done)
        return np.array([(int(self.spans[span]["base"]) + done * self.alignment, slots, 0, 0, 0)], INDEX)[0]


def _ahead(jobs: Iterable, work: Callable) -> Iterator[tuple[Any, Any]]:
    """Yield ``(job, work(job))``, running one job in advance in another thread."""
    with ThreadPoolExecutor(1) as pool:
        previous = None
        for job in jobs:
            current = (job, pool.submit(work, job))
            if previous is not None:
                yield previous[0], previous[1].result()
            previous = current
        if previous is not None:
            yield previous[0], previous[1].result()


def _strided(data: bytes, dtype: np.dtype, step: int, count: int, offset: int = 0) -> np.ndarray:
    """*count* values, one every *step* bytes; *step* may be smaller than the type."""
    usable = max(0, (len(data) - offset - dtype.itemsize) // step + 1) if len(data) > offset else 0
    return np.ndarray((min(count, usable),), dtype, data, offset, (step,))


def _valid_state(state: dict) -> bool:
    """Whether the content of ``search.json`` has the shape :class:`Search` relies on."""
    def number(value, *, optional=False):
        return type(value) in (int, float) or (optional and value is None)

    steps = [*state["generations"], *([state["pending"]] if state["pending"] is not None else [])]
    known = ("unknown", "ne", *FIRST_OPERATORS, *COMPARISONS)
    alignment = state["alignment"]
    return state["format"] == FORMAT and state["type"] in VALUE_TYPES and type(state["pid"]) is int and \
        type(alignment) is int and 0 < alignment <= 4096 and not alignment & (alignment - 1) and \
        isinstance(state["filters"], dict) and isinstance(state.get("process", ""), str) and all(
            step["operator"] in known and number(step["value"], optional=True) and number(step["value2"], optional=True)
            and number(step["seconds"]) and all(type(step[k]) is int and step[k] >= 0 for k in (
                "count", "read_bytes", "unreadable_bytes")) for step in steps) and \
        (state["pending"] is None or all(type(state["pending"][k]) is int and state["pending"][k] >= 0
                                         for k in ("done", "total", "size")))


class Search:
    """A typed value search whose state lives in *directory*.

    ::

        search = Search.create("/tmp/s1", client, "int32")
        search.first("unknown")
        ...                               # the value goes down in the program
        search.next("decreased")
        search.next("eq", 95)
        search.results(limit=20)

    Each step adds a generation, and :meth:`undo` goes back one. ``first`` and
    ``next`` accept a *time_limit*: when it runs out they return with
    :attr:`pending` set, and :meth:`resume` carries on, even from another
    program through :meth:`open`.
    """

    def __init__(self, directory: str | os.PathLike, client: CEServerClient | None, state: dict):
        self.directory = Path(directory)
        self.client = client
        self._state = state
        self.type = VALUE_TYPES[state["type"]]
        self.alignment: int = state["alignment"]
        self._dtype = DTYPES[self.type.code]

    # Life cycle

    @classmethod
    def create(cls, directory: str | os.PathLike, client: CEServerClient, value_type: str, *,
               alignment: int | None = None, start: int = 0, end: int | None = None,
               writable: bool | None = True, executable: bool | None = None,
               shared: bool | None = None) -> Search:
        """Prepare a search in a new or empty directory. Nothing is read yet."""
        if value_type not in VALUE_TYPES:
            raise ValueError(f"Unknown value type {value_type!r}; expected one of {', '.join(VALUE_TYPES)}")
        alignment = VALUE_TYPES[value_type].size if alignment is None else alignment
        if alignment < 1 or alignment & (alignment - 1) or alignment > 4096:
            raise ValueError("alignment must be a power of two up to 4096")
        path = Path(directory)
        path.mkdir(parents=True, exist_ok=True)
        if any(path.iterdir()):
            raise FileExistsError(f"{path} is not empty")
        search = cls(path, client, {
            "format": FORMAT, "type": value_type, "alignment": alignment, "pid": client.pid,
            "filters": {"start": start, "end": end, "writable": writable, "executable": executable, "shared": shared},
            "generations": [], "pending": None})
        search._save()
        return search

    @classmethod
    def open(cls, directory: str | os.PathLike, client: CEServerClient | None = None) -> Search:
        """Open an existing search. Without a client, its results can be read but not refined."""
        try:
            state = json.loads((Path(directory) / "search.json").read_text(encoding="utf-8"))
            valid = _valid_state(state)
        except (KeyError, TypeError, AttributeError, ValueError, RecursionError):
            valid = False
        if not valid:
            raise ValueError("Not a usable search: its file is damaged, or from another version")
        if client is not None and client.pid != state["pid"]:
            raise OperationFailedError(
                f"This search was made in process {state['pid']}: its addresses mean nothing in process {client.pid}")
        return cls(directory, client, state)

    def _save(self):
        temporary = self.directory / "search.json.tmp"
        temporary.write_text(json.dumps(self._state, indent=1), encoding="utf-8")
        temporary.replace(self.directory / "search.json")

    def delete(self):
        """Remove the files of this search, and its directory if nothing else is there."""
        for pattern in ("search.json", "search.json.tmp", "*.dat", "*.npy"):
            for file in self.directory.glob(pattern):
                file.unlink()
        if not any(self.directory.iterdir()):
            self.directory.rmdir()

    # State

    @property
    def generations(self) -> list[dict]:
        """Finished steps: operator, values, count, seconds, bytes read."""
        return self._state["generations"]

    @property
    def pending(self) -> dict | None:
        """The step that ran out of time, with ``done`` and ``total`` blocks."""
        return self._state["pending"]

    def __len__(self) -> int:
        return self.generations[-1]["count"] if self.generations else 0

    @property
    def disk_bytes(self) -> int:
        return sum(file.stat().st_size for file in self.directory.iterdir())

    def _path(self, number: int, suffix: str) -> Path:
        return self.directory / f"{number:04}.{suffix}"

    def undo(self):
        """Forget the unfinished step, or else the last finished one."""
        number = len(self.generations)
        if self.pending is None:
            if not self.generations:
                raise ValueError("Nothing to undo")
            self.generations.pop()
            number -= 1
        self._state["pending"] = None
        self._save()
        for suffix in ("dat", "npy", "plan.npy"):
            self._path(number, suffix).unlink(missing_ok=True)

    # Steps

    def first(self, operator: str = "unknown", value=None, value2=None, *,
              time_limit: float | None = None, progress: Callable[[int, int], None] | None = None) -> int:
        """Start: ``unknown``, ``eq``, ``gt``, ``lt`` or ``between``. Returns the number of matches."""
        if self.generations or self.pending:
            raise ValueError("This search has already started")
        if operator != "unknown":
            if operator not in FIRST_OPERATORS:
                raise ValueError(f"First operator must be unknown, {', '.join(FIRST_OPERATORS)}")
            value_range(self.type, operator, value, value2)  # checks the values
        spans, unreadable = readable_spans(self._live(), **self._state["filters"])
        plan = []
        for low, high in spans:
            low += -low % self.alignment
            if low + self.type.size <= high:
                plan.append((low, (high - self.type.size - low) // self.alignment + 1))
        np.save(self._path(0, "plan.npy"), np.array(plan, [("base", "<u8"), ("slots", "<u8")]))
        return self._begin(operator, value, value2, unreadable, time_limit, progress)

    def next(self, operator: str, value=None, value2=None, *,
             time_limit: float | None = None, progress: Callable[[int, int], None] | None = None) -> int:
        """Keep the matches that satisfy a condition now. Returns how many are left.

        ``eq``, ``ne``, ``gt``, ``lt``, ``between``; or compared with the last
        step: ``changed``, ``unchanged``, ``increased``, ``decreased``,
        ``increased_by`` and ``decreased_by`` (which take the difference).
        """
        if self.pending:
            raise ValueError("Call resume() or undo() first: a step is not finished")
        if not self.generations:
            raise ValueError("Call first() before next()")
        if operator not in (*FIRST_OPERATORS, "ne", *COMPARISONS):
            raise ValueError(f"Unknown operator {operator!r}")
        if operator.endswith("_by"):
            value_range(self.type, "gt", value)
        elif operator not in COMPARISONS:
            value_range(self.type, operator, value, value2)
        return self._begin(operator, value, value2, 0, time_limit, progress)

    def _source(self, number: int):
        """The blocks step *number* has to go through."""
        return self._load_index(number - 1) if number else _Plan(np.load(self._path(0, "plan.npy")), self.alignment)

    def _live(self) -> CEServerClient:
        if self.client is None:
            raise OperationFailedError("This search was opened without a client")
        if self.client.pid != self._state["pid"]:
            raise OperationFailedError("The client has moved to another process")
        return self.client

    def _begin(self, operator, value, value2, unreadable, time_limit, progress) -> int:
        number = len(self.generations)
        self._path(number, "dat").write_bytes(b"")
        np.save(self._path(number, "npy"), np.zeros(0, INDEX))
        source = self._source(number)
        self._state["pending"] = {
            "operator": operator, "value": value, "value2": value2, "done": 0, "total": len(source),
            "count": 0, "size": 0, "seconds": 0.0, "read_bytes": 0, "unreadable_bytes": unreadable}
        self._save()
        return self.resume(time_limit=time_limit, progress=progress)

    def resume(self, *, time_limit: float | None = None,
               progress: Callable[[int, int], None] | None = None) -> int:
        """Carry on with the unfinished step. Returns the matches found so far."""
        step = self.pending
        if step is None:
            raise ValueError("No step is waiting")
        client = self._live()
        number = len(self.generations)
        source = self._source(number)
        entries = list(np.load(self._path(number, "npy")))
        keep = self._condition(step["operator"], step["value"], step["value2"])
        began, resumed_at = time.monotonic(), step["done"]
        previous = open(self._path(number - 1, "dat"), "rb") if number else None
        try:
            with open(self._path(number, "dat"), "r+b") as output:
                # What follows the last checkpoint was written by an interrupted run
                output.truncate(step["size"])
                output.seek(step["size"])
                batches = (range(i, min(i + BATCH, len(source))) for i in range(step["done"], len(source), BATCH))

                def limited():
                    for batch in batches:
                        if time_limit is not None and batch.start > resumed_at and \
                                time.monotonic() - began >= time_limit:
                            return
                        if batch.start % (64 * BATCH) == 0 and shutil.disk_usage(self.directory).free < DISK_RESERVE:
                            raise OperationFailedError("The disk is almost full: undo this step, or search a smaller range")
                        yield batch

                def fetch(batch):
                    old = [self._load_block(previous, source[i]) if number else None for i in batch]
                    return old, self._read_blocks(client, source[batch.start:batch.stop], old)

                for batch, (old, new) in _ahead(limited(), fetch):
                    written = [self._filter(output, source[i], before, after, keep)
                               for i, before, after in zip(batch, old, new)]
                    # Nothing before this line changes the state: an interruption
                    # only loses the current batch
                    written = [entry for entry in written if entry is not None]
                    entries += written
                    step["count"] += sum(int(entry["count"]) for entry in written)
                    step["read_bytes"] += sum(len(data) for pieces in new for _, data in pieces)
                    step["done"], step["size"] = batch.stop, output.tell()
                    if progress is not None:
                        progress(batch.stop, len(source))
        finally:
            if previous is not None:
                previous.close()
            step["seconds"] = round(step["seconds"] + time.monotonic() - began, 3)
            np.save(self._path(number, "npy"), np.array(entries, INDEX))
            if step["done"] >= len(source):
                self.generations.append({k: v for k, v in step.items() if k not in ("done", "total", "size")})
                self._state["pending"] = None
            self._save()
        return step["count"]

    def _condition(self, operator, value, value2) -> Callable:
        if operator == "unknown":
            return lambda old, new: np.ones(len(new), bool)
        with_old = {
            "changed": lambda old, new: new != old, "unchanged": lambda old, new: new == old,
            "increased": lambda old, new: new > old, "decreased": lambda old, new: new < old}
        if operator in with_old:
            return with_old[operator]
        if operator.endswith("_by"):
            if self.type.is_float:
                delta = value if operator == "increased_by" else -value
                slack = max(abs(delta) * 1e-4, 1e-9)
                return lambda old, new: np.abs(new.astype("f8") - old.astype("f8") - delta) <= \
                    np.maximum(slack, np.abs(new) * 1e-6)
            bits = 8 * self.type.size
            wrapped = (value if operator == "increased_by" else -value) % (1 << bits)
            unsigned = np.dtype(f"<u{self.type.size}")
            return lambda old, new: new.astype(unsigned) - old.astype(unsigned) == unsigned.type(wrapped)
        low, high = value_range(self.type, operator, value, value2)
        if self.type.is_float:
            low, high = np.float64(low), np.float64(high)  # compare without rounding the limits
        else:
            info = np.iinfo(self._dtype)
            if low > info.max or high < info.min:
                return lambda old, new: np.zeros(len(new), bool)
            low, high = self._dtype.type(max(low, info.min)), self._dtype.type(min(high, info.max))
        if operator == "ne":
            return lambda old, new: new != low
        if low == high:
            return lambda old, new: new == low
        return lambda old, new: (new >= low) & (new <= high)

    # Blocks

    def _load_index(self, number: int) -> np.ndarray:
        try:
            index = np.load(self._path(number, "npy"))
        except (ValueError, EOFError, OSError) as exc:
            raise OperationFailedError(f"The files of this search are damaged: {exc}") from exc
        if index.dtype != INDEX or index.ndim != 1 or (index["slots"] > BLOCK).any():
            raise OperationFailedError("The files of this search are damaged")
        return index

    def _load_block(self, file, entry) -> tuple[np.ndarray | None, np.ndarray]:
        """Matching slots (None for all of them) and their values."""
        slots, count, kind = int(entry["slots"]), int(entry["count"]), entry["kind"]
        if kind == ZERO:
            return None, np.zeros(slots, self._dtype)
        file.seek(int(entry["offset"]))
        if kind == SPARSE:
            numbers = np.frombuffer(file.read(4 * count), "<u4")
            return numbers, np.frombuffer(file.read(self.type.size * count), self._dtype)
        memory = file.read((slots - 1) * self.alignment + self.type.size)
        values = _strided(memory, self._dtype, self.alignment, slots)
        if kind == FULL:
            return None, values
        bitmap = np.frombuffer(file.read((slots + 7) // 8), "u1")
        numbers = np.flatnonzero(np.unpackbits(bitmap, count=slots))
        return numbers.astype("<u4"), values[numbers]

    def _read_blocks(self, client, entries, old) -> list[list[tuple[int, bytes]]]:
        """Current memory of each block, as ``(first slot, data)`` pieces that cover its matches."""
        step, size = self.alignment, self.type.size
        requests, owners = [], []
        for i, entry in enumerate(entries):
            base, slots = int(entry["base"]), int(entry["slots"])
            numbers = old[i][0] if old[i] is not None else None
            if numbers is None or len(numbers) * 16 > slots:
                pieces = [(0, slots - 1)]
            else:  # few matches: do not read what lies between distant ones
                cuts = np.flatnonzero(np.diff(numbers.astype("i8")) * step > 512) + 1
                pieces = [(int(group[0]), int(group[-1])) for group in np.split(numbers, cuts) if len(group)]
            for first, last in pieces:
                requests.append((base + first * step, (last - first) * step + size))
                owners.append((i, first))
        blocks: list[list[tuple[int, bytes]]] = [[] for _ in entries]
        for (i, first), data in zip(owners, client.read_many(requests)):
            if data is not None:
                blocks[i].append((first, data))
        return blocks

    def _filter(self, output, source, before, after, keep):
        """Write the slots of one block that match; returns its index entry, or None."""
        slots, step, size = int(source["slots"]), self.alignment, self.type.size
        numbers, values = before if before is not None else (None, None)
        kept_numbers, kept_values = [], []
        for first, data in after:
            new = _strided(data, self._dtype, step, slots)
            if numbers is None:
                here, old = None, new if values is None else values[:len(new)]
            else:
                low, high = np.searchsorted(numbers, (first, first + len(new)))
                here, old = numbers[low:high], values[low:high]
                new = new[here - first]
            chosen = keep(old, new)
            kept_numbers.append(np.flatnonzero(chosen).astype("<u4") if here is None else here[chosen])
            kept_values.append(new[chosen])
        count = sum(map(len, kept_numbers))
        if not count:
            return None
        whole = (slots - 1) * step + size
        offset = output.tell()
        if len(after) == 1 and len(after[0][1]) == whole and count * (4 + size) > whole + slots // 8:
            memory = after[0][1]
            if count == slots:
                if not np.frombuffer(memory, "u1").any():
                    return self._entry(source, slots, count, ZERO, 0)
                output.write(memory)
                return self._entry(source, slots, count, FULL, offset)
            bitmap = np.zeros(slots, bool)
            bitmap[kept_numbers[0]] = True
            output.write(memory)
            output.write(np.packbits(bitmap).tobytes())
            return self._entry(source, slots, count, DENSE, offset)
        output.write(np.concatenate(kept_numbers).astype("<u4").tobytes())
        output.write(np.concatenate(kept_values).astype(self._dtype).tobytes())
        return self._entry(source, slots, count, SPARSE, offset)

    @staticmethod
    def _entry(source, slots, count, kind, offset):
        return np.array([(source["base"], slots, count, kind, offset)], INDEX)[0]

    # Results

    def results(self, offset: int = 0, limit: int = 100) -> list[tuple[int, int | float]]:
        """``(address, value)`` pairs in address order, with the values of the last step."""
        if not self.generations or limit <= 0:
            return []
        number = len(self.generations) - 1
        index = self._load_index(number)
        ends = np.cumsum(index["count"], dtype="u8")
        found: list = []
        with open(self._path(number, "dat"), "rb") as file:
            for i in range(int(np.searchsorted(ends, offset, "right")), len(index)):
                skip = max(0, offset - int(ends[i] - index[i]["count"]))
                numbers, values = self._load_block(file, index[i])
                values = values[skip:skip + limit - len(found)]
                slots = range(skip, skip + len(values)) if numbers is None else \
                    numbers[skip:skip + len(values)].tolist()
                base = int(index[i]["base"])
                found += [(base + slot * self.alignment, v) for slot, v in zip(slots, values.tolist())]
                if len(found) >= limit:
                    break
        return found

    def addresses(self) -> Iterator[int]:
        """Every matching address, without loading them all."""
        offset = 0
        while page := self.results(offset, 65536):
            yield from (address for address, _ in page)
            offset += len(page)


# Snapshots

@dataclass(frozen=True)
class Change:
    address: int
    old: bytes
    new: bytes


class Snapshot:
    """A copy of memory in one compressed file, to be compared later.

    ``Snapshot.capture("before.cesnap", client)``, then
    ``Snapshot("before.cesnap").diff(client)`` or ``.diff(Snapshot("after.cesnap"))``.
    """
    MAGIC = b"CESNAP01"
    ENTRY = np.dtype([("base", "<u8"), ("size", "<u4"), ("stored", "<u4"), ("offset", "<u8")])

    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        with open(self.path, "rb") as file:
            if file.read(8) != self.MAGIC:
                raise ValueError(f"{path} is not a snapshot")
            position = int.from_bytes(file.read(8), "little")
            if position == 0:
                raise ValueError(f"{path} was not finished")
            file.seek(position)
            self.index = np.frombuffer(file.read(), self.ENTRY)

    @classmethod
    def capture(cls, path: str | os.PathLike, client: CEServerClient, *, level: int = 1,
                time_limit: float | None = None, **filters) -> Snapshot:
        """Save the selected regions; same filters as :meth:`Search.create`, writable ones by default.

        A half-made snapshot is useless: when *time_limit* runs out, the file is
        removed and OperationFailedError is raised.
        """
        spans, _ = readable_spans(client, **filters)
        entries: list = []
        try:
            cls._write(path, client, spans, level, time_limit, entries)
        except FileExistsError:
            raise
        except BaseException:
            Path(path).unlink(missing_ok=True)
            raise
        return cls(path)

    @classmethod
    def _write(cls, path, client, spans, level, time_limit, entries):
        began = time.monotonic()
        with open(path, "xb") as file:
            file.write(cls.MAGIC + bytes(8))
            for number, (batch, contents) in enumerate(_ahead(_batches(spans), client.read_many)):
                if time_limit is not None and time.monotonic() - began > time_limit:
                    raise OperationFailedError("This snapshot takes too long: choose a module or a range")
                if number % 64 == 0 and shutil.disk_usage(Path(path).parent).free < DISK_RESERVE:
                    raise OperationFailedError("The disk is almost full")
                for (base, _), data in zip(batch, contents):
                    if data:
                        packed = zlib.compress(data, level)
                        entries.append((base, len(data), len(packed), file.tell()))
                        file.write(packed)
            position = file.tell()
            file.write(np.array(entries, cls.ENTRY).tobytes())
            file.seek(8)
            file.write(position.to_bytes(8, "little"))

    @property
    def memory_bytes(self) -> int:
        return int(self.index["size"].sum())

    def _blocks(self) -> Iterator[tuple[int, bytes]]:
        with open(self.path, "rb") as file:
            for entry in self.index:
                file.seek(int(entry["offset"]))
                size = int(entry["size"])
                data = zlib.decompressobj().decompress(file.read(int(entry["stored"])), size)
                if len(data) != size:
                    raise ValueError("Damaged snapshot")
                yield int(entry["base"]), data

    def read_many(self, requests: Sequence[tuple[int, int]]) -> list[bytes | None]:
        """Same contract as ``CEServerClient.read_many``: a snapshot can stand in for a client."""
        bases = self.index["base"]
        results: list[bytes | None] = []
        cached: tuple[int, bytes] = (-1, b"")
        with open(self.path, "rb") as file:
            for address, size in requests:
                parts = b""
                while len(parts) < size:
                    position = address + len(parts)
                    i = int(np.searchsorted(bases, np.uint64(position), "right")) - 1
                    if i < 0 or position >= int(bases[i]) + int(self.index[i]["size"]):
                        break
                    if cached[0] != i:
                        file.seek(int(self.index[i]["offset"]))
                        cached = i, zlib.decompress(file.read(int(self.index[i]["stored"])))
                    start = position - int(bases[i])
                    parts += cached[1][start:start + size - len(parts)]
                results.append(parts or None)
        return results

    def read_bytes(self, address: int, length: int) -> bytes | None:
        return self.read_many([(address, length)])[0]

    def diff(self, other: CEServerClient | Snapshot, *, gap: int = 4, max_changes: int = 10_000) -> list[Change]:
        """Ranges whose bytes differ in *other*, in address order.

        Differences less than *gap* bytes apart are joined, and a change ends at
        the end of a 256 KiB block. Memory missing from *other* is ignored.
        Stops after *max_changes*.
        """
        changes: list[Change] = []

        def batches():
            batch = []
            for block in self._blocks():
                batch.append(block)
                if len(batch) == BATCH:
                    yield batch
                    batch = []
            if batch:
                yield batch

        for batch, current in _ahead(batches(), lambda b: other.read_many([(base, len(data)) for base, data in b])):
            for (base, old), new in zip(batch, current):
                if new is None or new == old:
                    continue
                size = min(len(old), len(new))
                where = np.flatnonzero(np.frombuffer(old, "u1", size) != np.frombuffer(new, "u1", size))
                if not len(where):
                    continue
                cuts = np.flatnonzero(np.diff(where) > gap) + 1
                starts, ends = where[np.r_[0, cuts]], where[np.r_[cuts - 1, len(where) - 1]] + 1
                for low, high in zip(starts.tolist(), ends.tolist()):
                    changes.append(Change(base + low, old[low:high], new[low:high]))
                    if len(changes) >= max_changes:
                        return changes
        return changes


# Groups of values

@dataclass(frozen=True)
class GroupMatch:
    #: Lowest address of the group.
    address: int
    #: Address of each value, in the order they were given.
    addresses: tuple[int, ...]


def group_search(client: CEServerClient, values: Sequence[tuple[str, int | float]], window: int = 64, *,
                 ordered: bool = False, alignment: int | None = None, max_results: int = 1000,
                 time_limit: float | None = None, stats: ScanStats | None = None, **filters) -> list[GroupMatch]:
    """Find places where several known values lie within *window* bytes of each other.

    ::

        group_search(client, [("int32", 100), ("int32", 250), ("float", 1.5)], window=64)

    :param ordered: the values must also appear in the order given.
    :param alignment: default, the size of each type.
    :param stats: filled in with what was searched, and whether that was everything.
    """
    stats = stats if stats is not None else ScanStats()
    if not 2 <= len(values) <= 32:
        raise ValueError("A group holds 2 to 32 values")
    if not 1 <= window <= 65536:
        raise ValueError("window must be between 1 and 65536")
    items = []
    for name, value in values:
        kind = VALUE_TYPES.get(name)
        if kind is None:
            raise ValueError(f"Unknown value type {name!r}")
        value, _ = value_range(kind, "eq", value)
        items.append((kind, value, alignment or kind.size))
    spans, stats.unreadable_bytes = readable_spans(client, **filters)
    found: dict[tuple[int, ...], GroupMatch] = {}
    began = time.monotonic()
    for batch, contents in _ahead(_batches(spans, window), client.read_many):
        if time_limit is not None and time.monotonic() - began > time_limit:
            stats.timed_out = True
            break
        for (base, _), data in zip(batch, contents):
            if data:
                stats.scanned_bytes += min(len(data), BLOCK)
                for places in _groups_in(base, data, items, window, ordered):
                    # Blocks overlap by a window: the same group may come twice
                    found[places] = GroupMatch(min(places), places)
                    if len(found) >= max_results:
                        stats.truncated = True
                        return sorted(found.values(), key=lambda g: g.address)
    return sorted(found.values(), key=lambda g: g.address)


def _groups_in(base: int, data: bytes, items, window: int, ordered: bool) -> Iterator[tuple[int, ...]]:
    positions = []
    cache: dict = {}
    for kind, value, step in items:
        key = (kind, value, step)
        if key not in cache:
            offset = -base % step
            dtype = DTYPES[kind.code]
            array = _strided(data, dtype, step, len(data), offset)
            cache[key] = np.flatnonzero(array == dtype.type(value)) * step + offset
        if not len(cache[key]):
            return
        positions.append(cache[key])
    if ordered:
        for start in positions[0].tolist():
            chosen, floor = [start], start + items[0][0].size
            for (kind, _, _), candidates in zip(items[1:], positions[1:]):
                i = int(np.searchsorted(candidates, floor))
                if i == len(candidates) or candidates[i] + kind.size > start + window:
                    break
                chosen.append(int(candidates[i]))
                floor = chosen[-1] + kind.size
            else:
                yield tuple(base + p for p in chosen)
        return
    rarest = min(range(len(items)), key=lambda i: len(positions[i]))
    for anchor in positions[rarest].tolist():
        # Any window holding the anchor starts at one of the values around it
        near = sorted({int(p) for candidates in positions for p in
                       candidates[np.searchsorted(candidates, anchor - window):np.searchsorted(candidates, anchor, "right")]})
        for start in near:
            chosen = _place(positions, items, start, start + window)
            if chosen is not None and anchor in chosen:
                yield tuple(base + p for p in chosen)
                break


def _place(positions, items, low: int, high: int) -> list[int] | None:
    """One place for each value within ``[low, high)``, none overlapping another; or None."""
    options = [candidates[np.searchsorted(candidates, low):np.searchsorted(candidates, high)].tolist()
               for candidates in positions]
    options = [[p for p in places if p + kind.size <= high] for places, (kind, _, _) in zip(options, items)]
    # Those with the fewest places first: it settles nearly every case at once
    order = sorted(range(len(items)), key=lambda i: len(options[i]))
    chosen: dict[int, int] = {}
    budget = 20_000

    def fill(depth: int) -> bool:
        nonlocal budget
        if depth == len(order):
            return True
        i = order[depth]
        size = items[i][0].size
        for place in options[i]:
            budget -= 1
            if budget < 0:
                return False
            if all(place + size <= q or q + items[j][0].size <= place for j, q in chosen.items()):
                chosen[i] = place
                if fill(depth + 1):
                    return True
                del chosen[i]
        return False

    return [chosen[i] for i in range(len(items))] if fill(0) else None
