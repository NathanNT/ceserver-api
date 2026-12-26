"""Measure searches against a real ceserver, on the test program of tests/real.

    CESERVER_DIR=/path/to/bin python benchmarks/search_speed.py [MiB]

Prints a Markdown table. See docs/en/testing.md for CESERVER_DIR.
"""
import platform
import sys
import tempfile
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parents[1]), str(Path(__file__).parents[1] / "tests" / "real")]
from test_real import start, stop  # noqa: E402

from ceserver_api import CEServerClient  # noqa: E402
from ceserver_api.search import Search, Snapshot, group_search  # noqa: E402


def main(megabytes: int, port: int = 27870):
    process, target = start(port, str(megabytes))
    rows = []

    def measure(label, work, size=megabytes):
        began = time.perf_counter()
        note = work()
        seconds = time.perf_counter() - began
        rows.append(f"| {label} | {seconds:.2f} s | {size / seconds:,.0f} MiB/s | {note} |")

    try:
        with CEServerClient(port=port) as client, tempfile.TemporaryDirectory() as folder:
            client.open_process(target.pid)
            zone = {"start": target.bulk, "end": target.bulk + target.bulk_size}
            known = Search.create(f"{folder}/known", client, "int32", **zone)
            measure("`int32` equal to a value", lambda: f"{known.first('eq', 1000):,} matches")
            measure("same, refined", lambda: f"{known.next('unchanged'):,} matches")
            unaligned = Search.create(f"{folder}/unaligned", client, "int32", alignment=1, **zone)
            measure("`int32` equal, any address", lambda: f"{unaligned.first('eq', 1000):,} matches")
            unknown = Search.create(f"{folder}/unknown", client, "int32", **zone)
            measure("`int32`, unknown value", lambda: f"{unknown.first():,} kept, "
                                                      f"{unknown.disk_bytes / 2 ** 20:,.0f} MiB on disk")
            measure("then `unchanged`", lambda: f"{unknown.next('unchanged'):,} matches")
            measure("then `changed`", lambda: f"{unknown.next('changed'):,} matches")
            measure("group of 3 values", lambda: f"{len(group_search(client, [('int32', 1000), ('float', 2.5), ('int32', 7)], **zone))} matches")
            measure("bytes, by the server", lambda: f"{len(client.aob_scan('4B 00 ?? 04 C3 03 FE 1A', method='server', **zone))} matches")
            measure("bytes, by the client", lambda: f"{len(client.aob_scan('4B 00 ?? 04 C3 03 FE 1A', method='client', **zone))} matches")
            measure("snapshot", lambda: f"{Snapshot.capture(f'{folder}/snap', client, **zone).path.stat().st_size / 2 ** 20:,.0f} MiB on disk")
            measure("snapshot compared with memory", lambda: f"{len(Snapshot(f'{folder}/snap').diff(client))} changes")
    finally:
        stop(process)
    print(f"{megabytes} MiB, Python {platform.python_version()}, {platform.system()}, {platform.processor()}\n")
    print("| Search | Time | Speed | Result |\n| --- | --- | --- | --- |\n" + "\n".join(rows))


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 1024)
