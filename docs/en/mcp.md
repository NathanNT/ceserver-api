# MCP server

[Français](../fr/mcp.md)

`ceserver-mcp` speaks the Model Context Protocol over stdio. It needs Python 3.11 and the `mcp` extra, which installs the official MCP Python SDK (2.x):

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

Always present, read-only:

| Tool | Use |
| --- | --- |
| `connect` | connect to one of the configured hosts |
| `list_processes`, `open_process` | find a process, then select it by pid or exact name |
| `list_modules`, `list_threads`, `list_regions` | describe it |
| `read_memory` | typed values, pointers, raw bytes, UTF-8 or UTF-16 text |
| `resolve_pointer` | follow a pointer chain, in Cheat Engine's notation |
| `scan_pattern` | bytes with wildcards |
| `scan_value`, `refine_scan` | typed values, then narrowing down |
| `get_scan_results` | other pages of a scan; the last 8 are kept |

Present only with the matching option:

| Option | Tools |
| --- | --- |
| `--allow-write` | `write_memory`: checks the result and returns the previous bytes |
| `--allow-alloc` | `allocate_memory`, `free_memory` (only what it allocated) |
| `--allow-protect` | `change_protection` |
| `--allow-debug` | `trace_breakpoint`: records what executes, writes or accesses an address, then detaches; `read_registers` |

Each of these options requires at least one `--allow-process`. Without them the tools are not registered, so the assistant cannot see or call them.

Addresses are written `0x7f0012340000` or `libgame.so+0x1234`. 64-bit integers are returned as text, because many JSON readers round them.

## Options

| Option | Effect |
| --- | --- |
| `--host HOST[:PORT]` | a `ceserver` the tools may use; repeatable; default `127.0.0.1:52736` |
| `--allow-process NAME`, `PATH` or `PID` | only these processes can be opened, for reading too; repeatable |
| `--audit-log FILE` | append every change to a file, one JSON object per line |
| `--max-items` (200), `--max-read` (4096) | items per page, bytes per read or write |
| `--max-matches` (100000), `--scan-seconds` (60) | limits of a scan |
| `--timeout` (10) | seconds to wait for `ceserver` |

The limit of a scan is checked between regions, so a scan can last a little longer.

When a scan stops early, the result says so: `complete` is false, with `too_many_matches` or `out_of_time`.

## Example

To let an assistant work on a program you are developing, and change its memory:

```bash
claude mcp add my-game -- ceserver-mcp --allow-process /home/me/game/build/game --allow-write --audit-log /home/me/ceserver-audit.jsonl
```

## Choices made

- A full path is safer than a name in `--allow-process`: a program chooses the name it shows. On Android every app has the same path (`app_process64`), so use the package name there.
- Before each change, and every 5 seconds for reads, the server checks that the pid still belongs to the process that was opened.
- A lost connection is restored without help, and the process opened again if it is the same one. A read is then tried once more; a change never is.
- `trace_breakpoint` is not meant for programs whose threads end often: `ceserver` cannot detach cleanly from them, and must be restarted. The result says so.
- Changes are logged to stderr, and to `--audit-log`, before they happen. If the file cannot be written, the change is refused. The log holds the bytes written and those they replace: treat it as private.
- Debugging is offered as one self-contained tool: a breakpoint left waiting for the assistant's next message would freeze the program.
- Server settings, and suspending threads, are only available from Python.

## An alternative

[Canvas-CEServer-MCP](https://github.com/HinnliDev/Canvas-CEServer-MCP), by Hinnli (MIT licence), is a separate read-only MCP server for the `ceserver` shipped with the Canvas mod loader on Android. It is a single file, runs over HTTP, and finds the device on the local network by broadcast. This project contains none of its code; comparing the two led to the automatic reconnection and to the limits on process and module lists here.
