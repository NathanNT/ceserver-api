"""Pointer scan: find paths from a module to an address, that still work after a restart. Needs numpy."""
from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from .addresses import AddressExpression, Modules, resolve_all
from .data_classes import Architecture
from .errors import OperationFailedError
from .search import _ahead, _batches, np, readable_spans

if TYPE_CHECKING:
    from .client import CEServerClient

FORMAT = 1
MAX_POINTERS = 100_000_000


class PointerMap:
    """Every aligned pointer found in writable memory, sorted by where it points.

    Building it reads all writable memory once; many searches can then share it.
    Costs 16 bytes of memory per pointer.
    """

    def __init__(self, client: CEServerClient, *, start: int = 0, end: int | None = None,
                 time_limit: float | None = None, progress: Callable[[int, int], None] | None = None):
        began = time.monotonic()
        self.modules = Modules(client.enumerate_modules())
        size = client.pointer_size
        dtype = np.dtype("<u8" if size == 8 else "<u4")
        tagged = client.get_architecture() == Architecture.ARM64
        regions = client.enumerate_regions()
        # A pointer leads to a mapped place: these limits, merged, tell which values do
        limits: list[list[int]] = []
        for region in regions:
            if limits and limits[-1][1] == region.base:
                limits[-1][1] = region.end
            else:
                limits.append([region.base, region.end])
        lows = np.array([low for low, _ in limits], "<u8")
        highs = np.array([high for _, high in limits], "<u8")
        spans, _ = readable_spans(client, start=start, end=end, writable=True)
        spans = [(low + -low % size, high) for low, high in spans]
        total, done, found = sum(high - low for low, high in spans), 0, 0
        places, targets = [], []
        for batch, contents in _ahead(_batches(spans), client.read_many):
            if time_limit is not None and time.monotonic() - began > time_limit:
                raise OperationFailedError("Reading the pointers takes too long: allow more time, or give a start and an end")
            for (base, _), data in zip(batch, contents):
                if not data:
                    continue
                values = np.frombuffer(data, dtype, len(data) // size).astype("<u8")
                if tagged:
                    values = values & np.uint64(0x00FF_FFFF_FFFF_FFFF)
                candidates = np.flatnonzero(values >= 0x10000)
                values = values[candidates]
                region = np.searchsorted(lows, values, "right") - 1
                valid = region >= 0
                valid[valid] = values[valid] < highs[region[valid]]
                targets.append(values[valid])
                places.append(candidates[valid].astype("<u8") * np.uint64(size) + np.uint64(base))
                found += len(places[-1])
                if found > MAX_POINTERS:
                    raise OperationFailedError("Too many pointers to keep in memory: give a start and an end")
            done += sum(length for _, length in batch)
            if progress is not None:
                progress(done, total)
        target = np.concatenate(targets) if targets else np.zeros(0, "<u8")
        place = np.concatenate(places) if places else np.zeros(0, "<u8")
        order = np.argsort(target, kind="stable")
        self.targets, self.places = target[order], place[order]

    def __len__(self) -> int:
        return len(self.targets)

    def leading_to(self, address: int, reach: int) -> tuple[np.ndarray, np.ndarray]:
        """Where the pointers to ``[address - reach, address]`` are, and the offsets they need."""
        low = np.searchsorted(self.targets, np.uint64(max(0, address - reach)), "left")
        high = np.searchsorted(self.targets, np.uint64(address), "right")
        return self.places[low:high], address - self.targets[low:high].astype("i8")


@dataclass
class PointerScan:
    """Result of :func:`pointer_scan`: paths, shortest first. Save it, restart the program, rescan."""
    paths: list[AddressExpression]
    #: Limits that cut the scan short: "max_results", "max_nodes", "time_limit".
    stopped_by: list[str] = field(default_factory=list)
    #: How many times the paths have been checked against another state of the program.
    rescans: int = 0

    def save(self, path: str | os.PathLike):
        Path(path).write_text(json.dumps({
            "format": FORMAT, "rescans": self.rescans, "stopped_by": self.stopped_by,
            "paths": [str(p) for p in self.paths]}, indent=1), encoding="utf-8")

    @classmethod
    def load(cls, path: str | os.PathLike) -> PointerScan:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            valid = data["format"] == FORMAT and type(data["rescans"]) is int and \
                all(isinstance(text, str) for text in (*data["paths"], *data["stopped_by"]))
            if not valid:
                raise ValueError("unknown format")
            return cls([AddressExpression.parse(text) for text in data["paths"]], list(data["stopped_by"]), data["rescans"])
        except (KeyError, TypeError, AttributeError, ValueError, RecursionError) as exc:
            raise OperationFailedError(f"{Path(path).name} is not a usable pointer scan: {exc}") from exc

    def resolve(self, client: CEServerClient) -> list[int | None]:
        """Where each path leads now, or None. All paths advance together, level by level."""
        return resolve_all(client, self.paths)

    def rescan(self, client: CEServerClient, address: int) -> PointerScan:
        """Keep the paths that lead to *address* in the program as it is now."""
        kept = [path for path, place in zip(self.paths, self.resolve(client)) if place == address]
        return PointerScan(kept, list(self.stopped_by), self.rescans + 1)


def pointer_scan(client: CEServerClient, address: int, *, max_depth: int = 5, max_offset: int = 2048,
                 max_results: int = 10_000, max_nodes: int = 500_000, time_limit: float | None = 60.0,
                 modules: Iterable[str] | None = None, pointer_map: PointerMap | None = None) -> PointerScan:
    """Find pointer paths that start in a module and lead to *address*.

    Works backwards: which pointers lead just before the address, which lead
    just before those, and so on, until one is found inside a module.

    :param max_depth: most pointers in a path.
    :param max_offset: largest offset added after a pointer.
    :param max_nodes: places examined before giving up.
    :param modules: names of the modules a path may start in; default, all.
    :param pointer_map: one made earlier, while the program had not changed.
    """
    if max_depth < 1 or max_offset < 0:
        raise ValueError("max_depth must be at least 1 and max_offset cannot be negative")
    began = time.monotonic()
    memory = pointer_map or PointerMap(client, time_limit=time_limit)
    names = memory.modules
    allowed = None if modules is None else {id(names.get(name)) for name in modules}

    def late(share: float = 1.0) -> bool:
        return time_limit is not None and time.monotonic() - began > time_limit * share

    scan = PointerScan([])
    if (own := memory.modules.describe(address)) is not None:
        scan.paths.append(AddressExpression.parse(own))
    # Each layer maps a place to the ways of getting from it to the target:
    # (offset, next place). A place is only examined at its shortest distance.
    distance = {address: 0}
    links: dict[int, list[tuple[int, int]]] = {}
    layer = [address]
    static: list[list[int]] = []
    examined = 0
    for depth in range(1, max_depth + 1):
        following: dict[int, None] = {}
        roots = []
        for place in layer:
            examined += 1
            if examined > max_nodes:
                scan.stopped_by.append("max_nodes")
                break
            if examined % 256 == 0 and late():
                scan.stopped_by.append("time_limit")
                break
            sources, offsets = memory.leading_to(place, max_offset)
            for source, offset in zip(sources.tolist(), offsets.tolist()):
                links.setdefault(source, []).append((offset, place))
                if source in distance:
                    continue
                distance[source] = depth
                module = names.find(source)
                if module is None:
                    following[source] = None
                elif allowed is None or id(module) in allowed:
                    roots.append(source)
        static.append(roots)
        if scan.stopped_by or not following:
            break
        layer = list(following)
    # Walk forward from the modules, one length after the other: if something cuts
    # the search short, the shortest paths are there. Only places close enough to
    # the target are entered, and the length is fixed, so cycles are harmless.
    found: list[AddressExpression] = []
    stop: list[str] = []
    steps = 0

    def walk(place: int, offsets: tuple[int, ...], left: int, module: str, offset: int):
        nonlocal steps
        steps += 1
        if steps % 256 == 0 and late(1.25):  # some time is left to use what was found
            stop.append("time_limit")
        for step, following_place in sorted(links.get(place, ())):
            if stop:
                return
            if left == 1:
                if following_place == address:
                    found.append(AddressExpression(module, offset, (*offsets, step)))
                    if len(found) >= max_results:
                        stop.append("max_results")
            elif distance.get(following_place, max_depth) < left and names.find(following_place) is None:
                walk(following_place, (*offsets, step), left - 1, module, offset)

    for length in range(1, max_depth + 1):
        for root in (root for roots in static[:length] for root in roots):
            module = names.find(root)
            walk(root, (), length, names.label(module), root - module.base)
    scan.stopped_by += dict.fromkeys(stop)
    scan.paths += sorted(set(found), key=lambda p: (len(p.offsets), sum(map(abs, p.offsets)), p.module, p.offset))
    return scan
