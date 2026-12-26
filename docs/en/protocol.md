# Protocol notes and limits

[Français](../fr/protocol.md)

Taken from the `ceserver` sources: `cheat-engine/cheat-engine`, commit `ec45d5f47f92a239ba0bf51ec5d04a7509c3fd37` (19 April 2025), folder `Cheat Engine/ceserver`. The last change there dates from August 2023. The server announces protocol version 6 and `CHEATENGINE Network 2.3`.

## Format

A request is one command byte, then a structure without padding, little endian. Replies have no header and no request number: the client must know their exact length, and one byte too many or too few shifts everything after it. The layouts are in [`structs.py`](../../ceserver_api/structs.py).

| Command | Request | Reply |
| --- | --- | --- |
| `READPROCESSMEMORY` (9) | handle u32, address u64, size u32, level u8 | level 0: size i32, data. Otherwise: size u32, compressed size u32, zlib stream (present even for size 0) |
| `VIRTUALQUERYEXFULL` (31) | handle i32, flags u8 | count u32, then base u64, size u64, protection u32, type u32 |
| `VIRTUALQUERYEX` (8) | handle i32, address u64 | result u8, protection u32, type u32, base u64, size u64 |
| `CREATETOOLHELP32SNAPSHOTEX` (35) | flags u32, pid u32 | threads: count i32, ids i32. Modules: entries until one with result 0. Processes: a handle |
| `AOBSCAN` (200) | handle u32, start u64, end u64, step i32, protection i32, length i32, pattern, mask | count i32, addresses u64 |
| `WAITFORDEBUGEVENT` (13) | handle u32, milliseconds i32 | result i32, then if not 0: event i32, thread i64, address u64 |

## CMD_AOBSCAN

- A mask byte `?` matches anything. Any other value compares.
- The server takes the pattern's length from `strlen(mask)`, although it adds no terminator, and so reads past the end of its buffer. The client sends one more byte, so that the mask ends with a zero.
- `step` is the distance between two tries. It must divide 4096.
- `protection` is a mask: a region is searched if it has at least one of these bits.
- Memory is searched in separate blocks of 4096 bytes. **A match that crosses two blocks is missed**, or compared with unrelated bytes. The client ignores what the server finds there and checks these places itself.
- The search always goes to the end of the last region, beyond `end`. It returns 5,000,000 addresses at most, and -1 if it falls on an empty region.

## Other behaviours the client works around

| Upstream | Client |
| --- | --- |
| `ceserver.h` declares the entries of `VIRTUALQUERYEXFULL` in another order than the one sent | follows what is sent |
| `VIRTUALQUERYEXFULL` sends nothing at all when it fails | sends a version request behind it, whose reply reveals the failure |
| options cannot be found by name until they have been listed once | lists them first |
| `CMD_STOPDEBUG` exists but does nothing; closing a debugger's connection politely leaves the target traced for good | drops the connection instead |
| detaching never ends if a thread is already stopped | resumes everything first |
| detaching never ends either if a thread ended during the session (seen on a real server) | can only warn: restart `ceserver`, or use the [corrected version](../../patches/README.md) |
| waiting for an event makes the server forget suspended threads | refuses to wait until they are resumed |
| `GETTHREADCONTEXT` attaches to any thread of the system, not only those of the open process | checks the thread first |
| only the current thread's breakpoint is removed when several are stopped, and what remains would kill the program | repeats until nothing fires |
| `CHANGEMEMORYPROTECTION` answers 0 both on success and when the extension is missing | checks the region afterwards |
| through ptrace, `WRITEPROCESSMEMORY` counts bytes it did not write: 8 out of 16 at an unmapped address | `verify=True` |
| modules linked at a fixed address, and files it cannot open, get a wrong size | measures them from their headers in memory |
| unknown commands are ignored, and the bytes that follow are taken for commands | only sends `AOBSCAN` to version 6 and later |

## Limits

- Tested on x86-64 Linux only, with a 64-bit target, and a 32-bit one for architecture and pointers. **Android, ARM and ARM64 are untested**, including register layouts and tagged pointers.
- Written for protocol version 6, that of Cheat Engine 7.6. Another version (7.5 announces 5) triggers a warning, and may not work.
- Process names come as a path and `argv[0]` separated by a space. When they contain spaces themselves, telling them apart is a guess.
- A mapping without any right (`---p`) is reported as read-only. The server's scan stops at the first unreadable page of a region. The client's moves forward by one megabyte, and gives up on the region when such a step starts with an unreadable page. What is known to be unreadable is counted in `unreadable_bytes`; a hole met by the server in the middle of a region is not.
- Mapping lines are cut at 200 characters by the server.
- The program keeps running during a scan: values can change between reading and use.
