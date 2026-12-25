"""Show which code writes to an address, with a hardware breakpoint.

This attaches a debugger: use it on your own programs only.

    python examples/find_writers.py my_game 0x5581c0de4010
"""
import argparse

from ceserver_api import BreakpointType, CEServerClient

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("name", help="part of a process name")
parser.add_argument("address", type=lambda text: int(text, 0))
parser.add_argument("--host", default="127.0.0.1")
parser.add_argument("--port", type=int, default=52736)
options = parser.parse_args()

with CEServerClient(options.host, options.port) as client:
    client.get_handle(options.name)
    modules = client.enumerate_modules()
    with client.debug() as debugger:
        debugger.set_breakpoint(options.address, BreakpointType.WRITE, size=4)
        for _ in range(5):
            event = debugger.wait_event(timeout=5)
            if event is None:
                print("No more writes")
                break
            if event.address == options.address:
                pointer = debugger.get_thread_context(event.thread_id).instruction_pointer
                module = next((m for m in modules if m.base <= pointer < m.end), None)
                where = f"{module.name}+{pointer - module.base:#x}" if module else "?"
                print(f"thread {event.thread_id}, just before {pointer:#x} ({where})")
            debugger.continue_event(event)
