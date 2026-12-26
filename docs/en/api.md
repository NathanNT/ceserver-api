# API

[Français](../fr/api.md)

Everything below is imported from `ceserver_api`.

## Connection

```python
CEServerClient(host="127.0.0.1", port=52736, timeout=10.0, connect_timeout=5.0)
```

`timeout` is how long the client waits without receiving any data. Use the client as a context manager, or call `connect()` and `disconnect()`.

| Member | Result |
| --- | --- |
| `connected` | whether the connection is open |
| `server_version`, `server_version_string` | protocol version and version text |
| `get_version()`, `is_android()`, `get_abi()` | the same text, a boolean, an `ABI` |
| `get_options()`, `get_option_value(name)`, `set_option_value(name, value)` | server settings, shared by all its clients |

A client can be used from several threads: exchanges are serialised by a lock. If an exchange is cut short (timeout, disconnection, malformed reply), the connection is closed, because a late reply would be taken for the next one. Call `connect()` and `open_process()` again.

### Errors

All derive from `CEServerError`.

| Exception | Meaning |
| --- | --- |
| `CEConnectionError` (also a `ConnectionError`) | connection refused or lost |
| `NotConnectedError` | a `CEConnectionError`: `connect()` was not called, or the connection was lost earlier |
| `CETimeoutError` (also a `TimeoutError`) | no answer in time |
| `ProtocolError` | the reply makes no sense |
| `ProcessNotFoundError`, `OpenProcessError` | no process has that name; no process is open, or it cannot be |
| `OperationFailedError` | the server reported a failure |

Memory that cannot be read is not an error: reads return `None`.

## Processes

| Method | Result |
| --- | --- |
| `enumerate_processes()` | list of `ProcessInfo(pid, name, raw_name, path)` |
| `get_handle(text)` | opens the first process whose name contains `text` |
| `open_process(pid)` | opens a process; without argument, the one in `client.pid` |
| `close_process()` | releases it; `disconnect()` does it too |
| `enumerate_modules()` | list of `ModuleInfo(base, part, size, file_offset, name, path)` |
| `get_module_base(text)` | base of the first module whose name contains `text`, or `None` |
| `enumerate_threads()` | list of thread ids |
| `get_architecture()`, `pointer_size` | an `Architecture`; 4 or 8 |

The server opens any process that exists. If it has no right to read it, every read returns `None`.

## Regions

`enumerate_regions(flags=RegionFlags.NONE)` returns `MemoryRegion` objects with `base`, `size`, `end`, `protection`, `type`, `writable`, `executable` and `shared`. Flags: `PAGED_ONLY`, `DIRTY_ONLY`, `NO_SHARED`.

`query_region(address)` returns the region from the page of `address` to its end. In a hole between two mappings, `is_mapped` is false. After the last mapping, it returns `None`.

The server does not report whether a region is readable.

## Reading

`read_byte`, `read_int16`, `read_uint16`, `read_int32`, `read_uint32`, `read_int64`, `read_uint64`, `read_float` and `read_double` take an address. They return `None` if any byte is unreadable.

| Method | Result |
| --- | --- |
| `read_bytes(address, length)` | bytes, fewer than asked if the range runs into unreadable memory, `None` if there are none |
| `read_many([(address, size), ...])` | a list of such results, with few network round trips |
| `read_str(address, length=256, unicode=False)` | text up to its terminator, UTF-8, or UTF-16 with `unicode=True`; `length` is in bytes |
| `read_ptr(address)` | a pointer of the target's size, or `None` below `0x10000` |
| `resolve_pointer(base, offsets)` | Cheat Engine's pointers: `[[base]+offsets[0]]+offsets[1]`; the last offset is only added |
| `read_pointer_chain(base, offsets)` | reads a pointer after adding each offset, including the last |

Reads accept `compress`, the zlib level (1 to 9) the server uses for its reply. It helps on slow links only.

On ARM64, `read_ptr` clears the top byte, where Android stores a tag. This has not been tested on a device.

## Writing

`write_byte`, `write_int16` ... `write_uint64`, `write_float`, `write_double`, `write_bytes(address, data, verify=False)` and `write_str(address, text, unicode=False, terminate=False)`.

They return an object whose `written` is the number of bytes the server claims. It can be too high (see [Protocol notes](protocol.md)); `write_bytes(..., verify=True)` reads the memory back and raises `OperationFailedError` if it differs.

## Searching for bytes

```python
found = client.aob_scan("4B 00 ?? 04", start=0, end=None, writable=None, executable=None,
                        method="auto", alignment=1, max_results=None, time_limit=None)
```

`??`, `?` or `*` match any byte, `4?` and `?B` half of one. A `bytes` object works too. The result is a list of addresses with two more attributes: `method`, and `stats` (`complete`, `truncated`, `timed_out`, `scanned_bytes`, `unreadable_bytes`).

- `"server"` uses `CMD_AOBSCAN`, and reads a few bytes around each page limit, where the server misses matches.
- `"client"` downloads the memory and searches locally.
- `"auto"` uses the server, unless the pattern has half-byte wildcards, is longer than 1024 bytes, or the server is older than 7.6.

Both methods find the same addresses in readable regions. With the server, `time_limit` is only checked between regions; when it is set, regions above 256 MiB are searched by the client.

## Searching for values

```python
scan = client.value_scan("int32", writable=True)   # int8 ... uint64, float, double
scan.first("eq", 100)              # eq, gt, lt, between
scan.next("decreased")             # the same, ne, changed, unchanged, increased, decreased
scan.results(offset=0, limit=50)   # [(address, value), ...]
scan.refresh()                     # current values, without filtering
```

Options: `alignment` (default, the size of the type), `start`, `end`, `writable`, `executable`, `max_results` (default 1,000,000), `time_limit`, `compress`. `len(scan)` is the number of matches. If `scan.truncated` is true, later matches are missing.

Only matching addresses are kept, in memory. To start from an unknown value, or for large programs, use `Search` in the [analysis tools](tools.md).

## Allocation and protection

| Method | Effect |
| --- | --- |
| `alloc(size, protection=PageProtection.READWRITE, preferred_base=0, use_extension=None)` | returns an address |
| `free(address, size)` | unmaps it |
| `change_protection(address, size, protection)` | returns the previous protection; `address` must start a page |

These make the target run code. By default the server loads its extension library into the process, which adds threads to it and prints to its standard output. `use_extension=False` makes `alloc` call `mmap` through ptrace instead; this setting stays in force on the server. `free` and `change_protection` always need the extension library, next to the `ceserver` binary.

## Debugging

```python
from ceserver_api import BreakpointType

with client.debug() as debugger:
    debugger.set_breakpoint(address, BreakpointType.WRITE, size=4, slot=0)
    event = debugger.wait_event(timeout=5)
    if event:
        print(event.address, debugger.get_thread_context(event.thread_id).registers)
        debugger.continue_event(event)
```

- Types: `EXECUTE`, `WRITE`, `READ`, `ACCESS`. x86 has no read-only breakpoint, so `READ` acts as `ACCESS`. Sizes: 1, 2 or 4. Slots: 0 to 3 on x86.
- `event.code` is a Linux signal number: 5 for a breakpoint. `event.is_virtual` marks threads created or gone.
- The thread stays stopped until `continue_event`, which must come before the next `wait_event`. Signals other than breakpoints are delivered to the program; pass a `ContinueMode` to choose, or to step.
- `suspend_thread(id)` and `resume_thread(id)` only work during a session. Resume the threads before waiting for events or changing breakpoints. The thread of the current event is already stopped, and cannot be suspended.
- Leaving the `with` block, even with Ctrl-C, removes the breakpoints, resumes the threads and detaches. If Python is killed before that, the target can stay stopped.
- If a thread of the program ends during the session, `ceserver` never detaches completely and keeps a processor busy: restart it. Such threads are listed in `ended_threads`, with a warning in the log.
- Threads created after the start are not watched. Use a session from one thread at a time.

`client.get_thread_context(id)` also works without a session, and stops the thread for a moment.

## Not included

Creating threads, loading libraries, the speed hack, named pipes, file access and setting registers exist in the protocol. They are left out: they were not needed, or could not be made reliable (`CMD_CREATETHREAD` ignores its parameter upstream).
