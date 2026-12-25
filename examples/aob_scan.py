"""Search a process for a byte pattern. ?? matches any byte.

    python examples/aob_scan.py my_game "4B 00 ?? 04 C3 03"
"""
import argparse

from ceserver_api import CEServerClient

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("name", help="part of a process name")
parser.add_argument("pattern")
parser.add_argument("--host", default="127.0.0.1")
parser.add_argument("--port", type=int, default=52736)
parser.add_argument("--writable", action="store_true", help="search writable memory only")
parser.add_argument("--method", choices=("auto", "server", "client"), default="auto")
options = parser.parse_args()

with CEServerClient(options.host, options.port) as client:
    client.get_handle(options.name)
    found = client.aob_scan(options.pattern, writable=True if options.writable else None,
                            method=options.method, max_results=1000)
    for address in found:
        print(hex(address), (client.read_bytes(address, 16) or b"").hex(" "))
    print(f"{len(found)} matches{'' if found.stats.complete else ' (incomplete)'}, method: {found.method}")
