"""List processes, or show the modules and regions of one.

    python examples/inspect_process.py
    python examples/inspect_process.py my_game
"""
import argparse

from ceserver_api import CEServerClient

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("name", nargs="?", help="part of a process name")
parser.add_argument("--host", default="127.0.0.1")
parser.add_argument("--port", type=int, default=52736)
options = parser.parse_args()

with CEServerClient(options.host, options.port) as client:
    print(client.server_version_string)
    if options.name is None:
        for process in client.enumerate_processes():
            print(f"{process.pid:>7}  {process.name}")
    else:
        client.get_handle(options.name)
        print(f"pid {client.pid}, {client.get_architecture().name}, {len(client.enumerate_threads())} threads")
        for module in client.enumerate_modules():
            print(f"{module.base:#x}  {module.size:>10}  {module.path}")
        regions = client.enumerate_regions()
        writable = sum(region.size for region in regions if region.writable)
        print(f"{len(regions)} regions, {writable / 2 ** 20:.1f} MiB writable")
