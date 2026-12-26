# Command line

[Français](../fr/cli.md)

```bash
pip install "ceserver-api[tools] @ git+https://github.com/NathanNT/ceserver-api"
ceserver processes
```

The command has the same name as Cheat Engine's server, which it connects to. The server is a separate program, usually started as `./ceserver`: see [Security](security.md) first.

## An investigation

Find the health of a character in a game, without knowing its value:

```console
$ ceserver scan int32 unknown -p my_game --workspace my-game
scan_id: scan-1
steps: unknown
total: 2188288
...
```

Lose 7 health points in the game, then:

```console
$ ceserver refine scan-1 decreased_by 7 -p my_game --workspace my-game
scan_id: scan-1
type: int32
steps: unknown, decreased_by 7
complete: yes
total: 1
address         value
0x5e069437e920  173
```

This address dies with the program. Find a path that lasts, check it after restarting the game (with the address found again), and save it:

```console
$ ceserver pointers health 0x5e069437e920 -p my_game --workspace my-game
$ ceserver pointers health 0x61c2a04d1920 --check -p my_game --workspace my-game
$ ceserver save Health "[[[my_game+0x4040]+0x10]+0x8]" int32 --workspace my-game
$ ceserver entries -p my_game --workspace my-game
id  group  name    address                        type   now_at          value  notes
1          Health  [[[my_game+0x4040]+0x10]+0x8]  int32  0x61c2a04d1920  173
```

## Commands

`ceserver COMMAND --help` describes each one.

| Command | Use |
| --- | --- |
| `processes [TEXT]` | list processes |
| `modules [TEXT]`, `regions` | describe a process |
| `read ADDRESS [TYPE] [-n COUNT]` | values, text, or bytes by default |
| `scan TYPE OPERATOR [VALUE]` | start a search: `unknown`, `eq`, `gt`, `lt`, `between` |
| `refine SCAN OPERATOR [VALUE]` | the same, `ne`, `changed`, `unchanged`, `increased`, `decreased`, `increased_by`, `decreased_by` |
| `results`, `undo`, `resume SCAN`, `scans` | manage searches |
| `pattern "4B 00 ?? 04"` | search for bytes |
| `pointers NAME ADDRESS [--check]` | pointer paths, and their check after a restart |
| `sign ADDRESS`, `find FILE` | make a signature, find it in another build |
| `structure ADDRESS... [--save NAME]` | guess the fields of one or more objects |
| `disassemble ADDRESS`, `symbol TEXT` | read the code |
| `entries`, `save NAME ADDRESS TYPE`, `remove ID`, `relocate` | saved addresses |
| `import FILE.CT`, `export FILE.CT` | Cheat Engine tables; their scripts are ignored |
| `write ADDRESS TYPE VALUE` | needs `--allow-write` |
| `trace ADDRESS KIND` | what executes, writes or accesses an address; needs `--allow-debug` |

Addresses are written `0x7f0012340000`, `libgame.so+0x1234`, or `[[libgame.so+0x10]+0x8]+0x4` to follow pointers. Quote those with brackets.

## Options

| Option | Effect |
| --- | --- |
| `-p`, `--process` | the process, by exact name or pid |
| `--workspace FOLDER` | keeps searches and saved addresses from one command to the next |
| `--json` | the result as JSON, for scripts |
| `--host HOST[:PORT]` | which `ceserver`; default `127.0.0.1:52736` |
| `--allow-process`, `--allow-write`, `--allow-debug`, `--audit-log` | permissions, as for the [MCP server](mcp.md#options) |
| `--scan-seconds` (60), `--timeout` (10) | time given to a search, and to an answer |

A search belongs to one run of the program: after a restart, start another. A search that runs out of time, or that you interrupt with Ctrl-C, is kept in the workspace, and `resume` carries on.

A workspace keeps the 16 most recently used searches of a program. Starting one more deletes the oldest: the output then names it, after `dropped_scans`. Its number is never used again.

The workspace holds copies of the program's memory. Treat it as private, and delete it when you are done. With the same folder, an assistant connected through `ceserver-mcp` sees the same saved addresses.

## Changing something

Nothing can be changed by default. Each write needs its option and the exact process it is meant for, is checked, and is logged on the error output.

```bash
ceserver write "[[[my_game+0x4040]+0x10]+0x8]" int32 100 --allow-write --allow-process my_game
```

With a single `--allow-process` that is a name or a pid, `-p` is not needed. It still is when `--allow-process` is a path.

Prefer the full path of the program, such as `--allow-process /home/me/game/my_game -p my_game`: a program chooses the name it shows. A pid is the weakest choice here. It is tied to one program for one run only, and each command is a run: if the program ends and another one receives its pid, the next command reaches that one. A number always means a pid, never a name.

## In scripts

With `--json`, lists come as `columns` and `rows`, and 64-bit integers as text. A signature made in one build is found in another:

```bash
ceserver sign my_game+0x1309 -p my_game --json > hurt.json
ceserver find hurt.json -p my_game --json
```

| Exit code | Meaning |
| --- | --- |
| 0 | done, even if a search finds nothing, or if the reader closes the output early, as `head` does |
| 1 | refused, or failed |
| 2 | wrong command line |
| 3 | the search is not finished: `resume` it |
| 4 | `ceserver` cannot be reached, or stopped answering |
| 130 | interrupted |

Text read in the program may hold anything. Control characters are escaped, so that it cannot drive your terminal.
