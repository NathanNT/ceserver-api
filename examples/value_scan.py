"""Find a variable by its value, refining as it changes in the program.

    python examples/value_scan.py my_game int32
"""
import argparse

from ceserver_api import CEServerClient

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("name", help="part of a process name")
parser.add_argument("type", nargs="?", default="int32")
parser.add_argument("--host", default="127.0.0.1")
parser.add_argument("--port", type=int, default=52736)
options = parser.parse_args()
number = float if options.type in ("float", "double") else int

with CEServerClient(options.host, options.port, timeout=30) as client:
    client.get_handle(options.name)
    scan = client.value_scan(options.type, writable=True)
    print(scan.first("eq", number(input("Current value: "))), "matches")
    while len(scan) > 1:
        answer = input("New value, or changed / unchanged / increased / decreased (empty to stop): ").strip()
        if not answer:
            break
        words = ("changed", "unchanged", "increased", "decreased")
        print(scan.next(answer) if answer in words else scan.next("eq", number(answer)), "matches")
    for address, value in scan.results(limit=20):
        print(hex(address), value)
