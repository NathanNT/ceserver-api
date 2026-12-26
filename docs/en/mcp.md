# MCP server

[Français](../fr/mcp.md)

`ceserver-mcp` speaks the Model Context Protocol over stdio. It needs Python 3.11 and the `mcp` extra, which installs the official MCP Python SDK (2.x) and the [analysis tools](tools.md):

```bash
pip install "ceserver-api[mcp] @ git+https://github.com/NathanNT/ceserver-api"
```

## Claude Code

```bash
claude mcp add ceserver -- ceserver-mcp --allow-process my_game
```

## Codex

```bash
codex mcp add ceserver -- ceserver-mcp --allow-process my_game
```

This writes to `~/.codex/config.toml`:

```toml
[mcp_servers.ceserver]
command = "ceserver-mcp"
args = ["--allow-process", "my_game"]
```

If the command is not found, give the full path of `ceserver-mcp`, in the `bin` (Linux, macOS) or `Scripts` (Windows) folder of the Python environment. `python -m ceserver_api.mcp_server` works too.

## Tools

Always present. None of them can change the program.

| Tool | Use |
| --- | --- |
| `connect`, `list_processes`, `open_process` | choose a program |
| `list_modules`, `list_threads`, `list_regions` | describe it |
| `read_memory`, `resolve_pointer` | typed values, pointers, bytes, text |
| `scan_value`, `refine_scan`, `undo_scan`, `resume_scan`, `list_scans`, `get_scan_results` | search for a known or unknown value, step by step |
| `scan_group`, `scan_pattern` | several values close together; bytes with wildcards |
| `take_snapshot`, `compare_snapshot` | see what changed |
| `find_pointers`, `check_pointers`, `make_signature`, `find_signature` | addresses that survive a restart or an update |
| `disassemble`, `find_symbol`, `find_references` | read the code |
| `guess_structure`, `view_structure`, `save_structure` | work out the fields of an object |
| `list_entries`, `add_entry`, `update_entry`, `remove_entry`, `relocate_entries` | the saved project |
| `import_table`, `export_table` | Cheat Engine tables, in the workspace |

Present only with the matching option:

| Option | Tools |
| --- | --- |
| `--allow-write` | `write_memory`: checks the result and returns the previous bytes |
| `--allow-alloc` | `allocate_memory`, `free_memory` (only what it allocated) |
| `--allow-protect` | `change_protection` |
| `--allow-debug` | `trace_breakpoint`: counts which instructions execute, write or access an address, then detaches; `read_registers` |

Each of these options requires at least one `--allow-process`. Without them the tools are not registered, so the assistant cannot see or call them.

Addresses are written `0x7f0012340000`, `libgame.so+0x1234` or `[[libgame.so+0x10]+0x8]+0x4`. 64-bit integers are returned as text, because many JSON readers round them. Lists come as `columns` and `rows`, in pages.

The server also offers ready-made requests (MCP prompts): `find_value`, `explain_structure`, `update_project`, and `find_code` with `--allow-debug`. In Claude Code, type `/` to see them.

## Options

| Option | Effect |
| --- | --- |
| `--host HOST[:PORT]` | a `ceserver` the tools may use; repeatable; default `127.0.0.1:52736` |
| `--workspace FOLDER` | keeps the project, searches and snapshots; default, a temporary folder removed at the end |
| `--allow-process NAME`, `PATH` or `PID` | only these processes can be opened, for reading too; repeatable |
| `--audit-log FILE` | append every change to a file, one JSON object per line |
| `--max-items` (200), `--max-read` (4096) | items per page, bytes per read or write |
| `--scan-seconds` (60) | time after which a search pauses |
| `--timeout` (10) | seconds to wait for `ceserver` |

A search that runs out of time is not lost: `complete` is false, and `resume_scan` carries on.

The 16 most recently used searches of a program are kept. Starting one more deletes the oldest, which the answer names in `dropped_scans`; its number is never used again.

With `--workspace`, the next session finds the saved addresses, and the searches too if the program is still running. The folder holds copies of the program's memory: treat it as private, and delete it when you are done. The assistant cannot name a file outside it.

## Example

To let an assistant work on a program you are developing, and change its memory:

```bash
claude mcp add my-game -- ceserver-mcp --allow-process /home/me/game/build/game --allow-write --audit-log /home/me/ceserver-audit.jsonl
```

## Choices made

- A full path is safer than a name in `--allow-process`: a program chooses the name it shows. On Android every app has the same path (`app_process64`), so use the package name there.
- A pid given to `--allow-process` stands for the program that has it when it is first opened, for one run of this server. A number always means a pid, never a name. If another program gets this pid later, it is refused until the server is restarted.
- Before each change, and every 5 seconds for reads, the server checks that the pid still belongs to the process that was opened.
- A lost connection is restored without help, and the process opened again if it is the same one. A read is then tried once more; a change never is.
- `trace_breakpoint` is not meant for programs whose threads end often: `ceserver` cannot detach cleanly from them, and must be restarted. The result says so.
- Changes are logged to stderr, and to `--audit-log`, before they happen. If the file cannot be written, the change is refused. The log holds the bytes written and those they replace: treat it as private.
- Debugging is offered as one self-contained tool: a breakpoint left waiting for the assistant's next message would freeze the program.
- Server settings, and suspending threads, are only available from Python.
- Five investigations with known answers check that the tools are enough to solve real problems: see [benchmarks/agent](../../benchmarks/agent/README.md).

## An alternative

[Canvas-CEServer-MCP](https://github.com/HinnliDev/Canvas-CEServer-MCP), by Hinnli (MIT licence), is a separate read-only MCP server for the `ceserver` shipped with the Canvas mod loader on Android. It is a single file, runs over HTTP, and finds the device on the local network by broadcast. This project contains none of its code; comparing the two led to the automatic reconnection and to the limits on process and module lists here.
