# Changes

[Français](../fr/changes.md)

## 0.3, in development

Added: searches on disk from an unknown value, snapshots, groups of values, pointer scans, address expressions, signatures, ELF symbols, structures, disassembly, access tracing, projects, `.CT` tables, the `ceserver` command, an Android test kit, and a patch for `ceserver`.

- Module sizes are measured in memory when a process is open, and may differ from those of `ceserver`.
- The MCP server returns lists as `columns` and `rows`. `--max-matches` is gone: searches are kept on disk without a limit. A plain number such as `400000` is refused as an address in text: write `0x`.
- The `mcp` extra now installs the analysis tools as well.

## 0.2, since 0.1.2

### Fixed

- Replies split by the network were truncated, and the following ones shifted.
- Compressed reads returned the compressed header instead of the data.
- `get_options()` sent three extra bytes, which the server took for three commands: later replies were shifted.
- `get_option_value()` and `set_option_value()` had no effect before `get_options()`.
- `enumerate_processes()` failed on a blank name.
- UTF-16 text stopped at the first zero byte, so after one Latin letter.
- `read_ptr()` read 8 bytes in 32-bit programs.
- The layout of `CeVirtualQueryExFullOutput` was wrong.
- Importing the package and creating a client changed the application's logging.

### Added

Regions, threads, architecture, `aob_scan`, `value_scan`, `read_many`, `resolve_pointer`, allocation, protection, debugging, registers, an exception hierarchy, use from several threads, and the MCP server.

### What can break existing code

- Python 3.10 is required. Version 0.1.2 announced 3.8, but already failed to import before 3.10.
- `open_process()` raises `OpenProcessError` when the server refuses. Before, every read then returned `None`. Reading without an open process raises it too.
- A failed connection raises `CEConnectionError` or `CETimeoutError`. They are still a `ConnectionError` and a `TimeoutError`, but no longer a `ConnectionRefusedError`.
- After a timeout or a disconnection, the connection is closed, and must be opened again.
- The default timeout is 10 seconds instead of 2.
- `write_str(..., unicode=True)` no longer writes a byte order mark, which programs do not expect.
- Typed reads return `None` when only part of the value is readable, instead of raising `struct.error`.
- `ProcessInfo.name` is the whole title when a program sets one with spaces (`nginx: master process ...`), instead of its last word.
- For a Wine program, it is `game.exe` instead of the whole Windows path.
- `read_ptr()` and `read_pointer_chain()` clear the top byte of pointers on ARM64.
- `compress` must be between 0 and 9.
- Opening a process releases the previous handle.
- Module bases and sizes are unsigned.

Existing method names and parameters have not changed. Everything that was raised as `Exception` can still be caught that way.
