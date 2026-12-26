"""The ``ceserver`` command: the workbench from a terminal.

Each command connects, opens the process, does one thing and leaves. What must
last from one command to the next (searches, saved entries) is in ``--workspace``.
"""
from __future__ import annotations

import argparse
import errno
import json
import logging
import os
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

try:
    from .cheat_table import export_table, import_table
    from .workbench import KINDS, Config, Workbench, is_pid
except ImportError as exc:
    raise SystemExit(f"{exc}\npip install 'ceserver-api[tools] @ git+https://github.com/NathanNT/ceserver-api'") from exc

from . import __version__
from .display import clean
from .errors import CEConnectionError, CEServerError, CETimeoutError
from .options import add_options, private_files, read_options, warn_about_hosts
from .project import ENTRY_TYPES
from .scanner import FIRST_OPERATORS, NEXT_OPERATORS, VALUE_TYPES

DONE, FAILED, USAGE, UNFINISHED, UNREACHABLE, INTERRUPTED = 0, 1, 2, 3, 4, 130
READ_TYPES = (*VALUE_TYPES, "pointer", "utf8", "utf16", "bytes")
WRITE_TYPES = (*VALUE_TYPES, "utf8", "utf16", "bytes")
#: Errors name the tools of the MCP server; here they are commands.
TOOLS = {"list_processes": "processes", "resume_scan": "resume", "undo_scan": "undo", "list_modules": "modules"}
ADDRESS = "0x7f00..., module+0x10, or [[module+0x10]+0x8]+0x4 to follow pointers"

COMMANDS: dict[str, Callable[[Workbench, argparse.Namespace], dict[str, Any]]] = {}


def command(name: str, *, process: str = "needed", workspace: bool = False) -> Callable:
    """Register a command: a function that returns its result, with its arguments given by :func:`options`.

    *process*: "needed", "optional", or "none". *workspace*: only makes sense with ``--workspace``.
    """
    def register(function):
        COMMANDS[name] = function
        function.process, function.workspace = process, workspace
        return function
    return register


def options(*arguments: tuple) -> Callable:
    """Arguments of a command: ``(names..., {settings})``."""
    def attach(function):
        function.arguments = arguments
        return function
    return attach


LIMIT = ("-n", "--limit", {"type": int, "default": 50, "help": "rows to show (default %(default)s)"})
OFFSET = ("--offset", {"type": int, "default": 0, "help": "rows to skip"})
MODULE = ("--module", {"help": "in this module only: exact name, or full path"})
RANGE = (MODULE, ("--start", {"help": "lowest address"}), ("--end", {"help": "end of the range"}))
OPERANDS = (("value", {"nargs": "?"}), ("value2", {"nargs": "?", "help": "upper limit of 'between'"}))


# Looking around

@command("processes", process="none")
@options(("filter", {"nargs": "?", "help": "part of a name or path"}), LIMIT, OFFSET)
def processes(bench, args):
    """list the processes ceserver can see"""
    return bench.list_processes(args.filter, args.offset, args.limit)


@command("modules")
@options(("filter", {"nargs": "?", "help": "part of a name or path"}), LIMIT, OFFSET)
def modules(bench, args):
    """list the executable and libraries of the process"""
    return bench.list_modules(args.filter, args.offset, args.limit)


@command("regions")
@options(("--writable", {"action": "store_true", "default": None}), ("--executable", {"action": "store_true", "default": None}),
         *RANGE[1:], LIMIT, OFFSET)
def regions(bench, args):
    """list the memory mappings"""
    return bench.list_regions(args.writable, args.executable, args.start, args.end, args.offset, args.limit)


@command("read")
@options(("address", {"help": ADDRESS}), ("type", {"nargs": "?", "default": "bytes", "choices": READ_TYPES}),
         ("-n", "--count", {"type": int, "help": "values, or bytes for text and bytes (default 1, or 64)"}))
def read(bench, args):
    """read values, text or bytes"""
    return bench.read_memory(args.address, args.type, args.count or (1 if args.type in (*VALUE_TYPES, "pointer") else 64))


@command("write")
@options(("address", {"help": ADDRESS}), ("type", {"choices": WRITE_TYPES}), ("value", {"help": "number, text, or bytes such as '4B 00'"}))
def write(bench, args):
    """write a value; needs --allow-write and --allow-process"""
    return bench.write_memory(args.address, args.type, args.value)


# Searching

@command("scan")
@options(("type", {"choices": tuple(VALUE_TYPES)}), ("operator", {"choices": ("unknown", *FIRST_OPERATORS)}), *OPERANDS, *RANGE,
         ("--all-memory", {"action": "store_true", "help": "not only writable memory"}),
         ("--unaligned", {"action": "store_true", "help": "try every address"}), LIMIT)
def scan(bench, args):
    """search for a value; with --workspace, refine it later"""
    return bench.scan_value(args.type, args.operator, args.value, args.value2, args.module, args.start, args.end,
                            None if args.all_memory else True, not args.unaligned, args.limit)


@command("refine", workspace=True)
@options(("scan", {}), ("operator", {"choices": (*NEXT_OPERATORS, "increased_by", "decreased_by")}), *OPERANDS, LIMIT)
def refine(bench, args):
    """keep the matches that satisfy a new condition"""
    return bench.refine_scan(args.scan, args.operator, args.value, args.value2, args.limit)


@command("resume", workspace=True)
@options(("scan", {}), LIMIT)
def resume(bench, args):
    """carry on with a scan that was interrupted or ran out of time"""
    return bench.resume_scan(args.scan, args.limit)


@command("undo", workspace=True)
@options(("scan", {}), LIMIT)
def undo(bench, args):
    """go back one step in a scan"""
    return bench.undo_scan(args.scan, args.limit)


@command("results", workspace=True)
@options(("scan", {}), LIMIT, OFFSET)
def results(bench, args):
    """show the matches of a scan again"""
    return bench.get_scan_results(args.scan, args.offset, args.limit)


@command("scans", workspace=True)
@options()
def scans(bench, args):
    """list the scans of this process"""
    return bench.list_scans()


@command("pattern")
@options(("pattern", {"help": "hexadecimal bytes, ?? for any: '4B 00 ?? 04'"}), *RANGE,
         ("--writable", {"action": "store_true", "default": None}), ("--executable", {"action": "store_true", "default": None}), LIMIT)
def pattern(bench, args):
    """search for bytes"""
    return bench.scan_pattern(args.pattern, args.module, args.start, args.end, args.writable, args.executable, args.limit)


# Stable addresses

@command("pointers", workspace=True)
@options(("name", {"help": "name to save them under"}), ("address", {"help": ADDRESS}),
         ("--check", {"action": "store_true", "help": "after a restart: keep the saved paths that lead to this address"}),
         ("--depth", {"type": int, "default": 4}), ("--max-offset", {"type": int, "default": 1024}), LIMIT)
def pointers(bench, args):
    """find pointer paths to an address, or check them after a restart"""
    if args.check:
        return bench.check_pointers(args.name, args.address, args.limit)
    return bench.find_pointers(args.address, args.name, args.depth, args.max_offset, args.limit)


@command("sign")
@options(("address", {"help": "start of a function, or a global variable"}),
         ("--loose", {"action": "store_true", "help": "ignore small constants and structure offsets too"}))
def sign(bench, args):
    """make a signature that finds code or data in another build"""
    return bench.make_signature(args.address, args.loose)


@command("find")
@options(("signature", {"help": "what 'sign --json' printed: a file, or - for the standard input"}))
def find(bench, args):
    """find the address of a signature"""
    return bench.find_signature(_signature(args.signature))


def _signature(source: str) -> dict[str, Any]:
    """From the output of 'sign --json', or its ``signature`` part alone."""
    try:
        data = json.loads(_text(source))
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{source} does not hold a signature: {exc}") from exc
    data = data.get("signature", data) if isinstance(data, dict) else None
    if not isinstance(data, dict):
        raise ValueError(f"{source} does not hold a signature")
    return data


def _text(source: str) -> str:
    if source == "-":
        return sys.stdin.read()
    # PowerShell writes redirected text with a byte order mark, in UTF-16 or UTF-8
    data = Path(source).read_bytes()
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")


# Understanding

@command("disassemble")
@options(("address", {"help": ADDRESS}), ("-n", "--count", {"type": int, "default": 20}), ("--thumb", {"action": "store_true"}))
def disassemble(bench, args):
    """show machine instructions"""
    return bench.disassemble(args.address, args.count, args.thumb)


@command("symbol")
@options(("name", {"help": "part of the name"}), MODULE, LIMIT)
def symbol(bench, args):
    """find functions and variables by name"""
    return bench.find_symbol(args.name, args.module, args.limit)


@command("structure")
@options(("addresses", {"nargs": "+", "metavar": "address", "help": "one or more objects of the same kind"}),
         ("--size", {"type": int, "default": 128, "help": "bytes to look at (default %(default)s)"}),
         ("--save", {"metavar": "NAME", "help": "keep the guess in the workspace"}),
         ("--use", {"metavar": "NAME", "help": "read with a saved structure instead of guessing"}))
def structure(bench, args):
    """guess the fields of an object, and compare several"""
    if args.use:
        return bench.view_structure(args.use, args.addresses)
    return bench.guess_structure(args.addresses, args.size, args.save or "structure", bool(args.save))


@command("trace")
@options(("address", {"help": ADDRESS}), ("kind", {"choices": tuple(KINDS)}), ("--size", {"type": int, "choices": (1, 2, 4), "default": 4}),
         ("--hits", {"type": int, "default": 20}), ("--seconds", {"type": float, "default": 5.0}), LIMIT)
def trace(bench, args):
    """find what executes, writes or reads an address; needs --allow-debug and --allow-process"""
    return bench.trace_breakpoint(args.address, args.kind, args.size, args.hits, args.seconds)


# Saved work

@command("entries", process="optional", workspace=True)
@options(LIMIT, OFFSET)
def entries(bench, args):
    """show the saved addresses, with their values if a process is given"""
    return bench.list_entries(args.offset, args.limit)


@command("save", process="optional", workspace=True)
@options(("name", {}), ("address", {"help": ADDRESS}), ("type", {"choices": ENTRY_TYPES}),
         ("--length", {"type": int, "default": 0, "help": "bytes, for text, utf16 and bytes"}), ("--notes", {"default": ""}),
         ("--group", {"action": "append", "default": [], "help": "folder; repeat it for a folder inside"}),
         ("--signature", {"metavar": "FILE", "help": "what 'sign --json' printed, for the module address it starts from"}))
def save(bench, args):
    """save an address"""
    signature = _signature(args.signature) if args.signature else None
    return bench.add_entry(args.name, args.address, args.type, args.length, args.notes, args.group, signature)


@command("remove", process="none", workspace=True)
@options(("id", {"type": int}))
def remove(bench, args):
    """remove a saved address"""
    return bench.remove_entry(args.id)


@command("relocate", workspace=True)
@options()
def relocate(bench, args):
    """after an update of the program, correct the addresses that have a signature"""
    return bench.relocate_entries()


@command("import", process="none", workspace=True)
@options(("file", {"help": "a .CT file; its scripts are ignored"}))
def import_(bench, args):
    """add a Cheat Engine table to the saved addresses"""
    return bench.add_table(import_table(args.file))


@command("export", process="none", workspace=True)
@options(("file", {"help": "the .CT file to create"}))
def export(bench, args):
    """write the saved addresses as a Cheat Engine table"""
    if Path(args.file).exists():
        raise FileExistsError(f"{args.file} already exists")
    export_table(bench.current_project(), args.file)
    return {"file": args.file, "entries": len(bench.current_project().entries)}


# Output

def show(result: dict[str, Any]) -> str:
    """Readable form of a result: its simple values, then its table."""
    lines = []
    for key, value in result.items():
        if key in ("notice", "hint", "columns", "rows", "offset", "next_offset", "ascii", "hex") or value in (None, [], {}):
            continue
        if key == "values" or (isinstance(value, list) and not any(isinstance(v, (list, dict)) for v in value)):
            lines += [_cell(v) for v in value] if key in ("values", "paths") else [f"{key}: {', '.join(map(_cell, value))}"]
        elif isinstance(value, dict):
            lines += [f"{key}:"] + [f"  {k}: {_cell(v) if not isinstance(v, dict) else ' '.join(f'{a}={b}' for a, b in v.items())}"
                                    for k, v in value.items()]
        elif isinstance(value, list):
            lines += [f"{key}:"] + ["  " + "  ".join(map(_cell, row)) for row in value]
        else:
            lines.append(f"{key}: {_cell(value)}")
    if "hex" in result:
        lines += _dump(result)
    if result.get("rows"):
        rows = [[_cell(v) for v in row] for row in result["rows"]]
        widths = [max(map(len, column)) for column in zip(result["columns"], *rows)]
        lines += ["  ".join(text.ljust(width) for text, width in zip(row, widths)).rstrip()
                  for row in [result["columns"], *rows]]
    if result.get("next_offset"):
        lines.append(f"({result['total'] - result['next_offset']} more)")
    return "\n".join(lines)


def _cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:.7g}"
    # Already escaped where it comes from the target; this also covers a workspace
    # that somebody else has written in
    return clean(",".join(map(str, value)) if isinstance(value, list) else str(value), 100_000)


def _dump(result: dict[str, Any]) -> list[str]:
    start, digits, letters = int(result["address"], 16), result["hex"].split(), result["ascii"]
    return [f"{start + i:#x}  {' '.join(digits[i:i + 16]):<47}  {letters[i:i + 16]}" for i in range(0, len(digits), 16)]


# Running

def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-p", "--process", metavar="NAME|PID", help="the process: exact name, or pid")
    common.add_argument("--json", action="store_true", help="print the result as JSON")
    add_options(common, assistant=False)
    parser = argparse.ArgumentParser(
        prog="ceserver", description="Inspect a process through Cheat Engine's ceserver. Cannot change it by default.",
        epilog="Exit codes: 0 done, 1 refused or failed, 2 wrong command line, 3 scan not finished (see 'resume'), "
               "4 ceserver cannot be reached, 130 interrupted.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for name, function in COMMANDS.items():
        text = function.__doc__ + ("; needs --workspace" if function.workspace else "")
        sub = commands.add_parser(name, help=function.__doc__, description=text[0].upper() + text[1:] + ".", parents=[common])
        for *names, settings in function.arguments:
            sub.add_argument(*names, **settings)
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(arguments)
    function = COMMANDS[args.command]
    config = read_options(parser, args)
    # A person at a terminal asks for the number of rows they want
    asked = [getattr(args, name) or 1 for name in ("limit", "count") if hasattr(args, name)]
    config.max_items = max(1, *asked) if asked else config.max_items
    config.max_read = 16 * 1024 * 1024
    if function.workspace and config.workspace is None:
        parser.error(f"'{args.command}' works on saved data: give --workspace FOLDER")
    if config.workspace is None and args.command == "structure" and (args.save or args.use):
        parser.error("saved structures are in the workspace: give --workspace FOLDER")
    process = args.process
    if process is None and len(config.processes) == 1 and not config.processes[0].startswith("/"):
        process = config.processes[0]
    if function.process == "needed" and process is None:
        parser.error("which process? give --process NAME or --process PID")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")  # a console may lack some characters
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING, format="%(message)s")
    warn_about_hosts(config)
    with private_files():
        return _run(args, function, config, process)


def _run(args: argparse.Namespace, function: Callable, config: Config, process: str | None) -> int:
    bench = None
    try:
        bench = Workbench(config)
        if function.process == "needed" or (function.process == "optional" and process is not None):
            bench.connect()
            bench.open_process(**({"pid": int(process)} if is_pid(process) else {"name": process}))
        elif args.command == "processes":
            bench.connect()
        result = function(bench, args)
        _print(json.dumps(result) if args.json else show(result))
        if args.command in ("scan", "refine", "resume") and not result["complete"]:
            kept = f"carry on with: ceserver resume {result['scan_id']}" if config.workspace else "allow more --scan-seconds"
            print(f"(not finished: {kept})", file=sys.stderr)
            return UNFINISHED
        if args.command == "scan" and config.workspace is None:
            print("(not kept: add --workspace FOLDER to refine this scan later)", file=sys.stderr)
        return DONE
    except (CEConnectionError, CETimeoutError) as exc:
        return _fail(exc, UNREACHABLE)
    except (CEServerError, ValueError, KeyError, OSError) as exc:
        return _fail(exc, FAILED)
    except (TypeError, AttributeError, IndexError, EOFError, RecursionError) as exc:
        return _fail(ValueError(f"unusable data, in the workspace or a file given ({type(exc).__name__}: {exc})"), FAILED)
    except KeyboardInterrupt:
        print("Interrupted. With --workspace, 'scans' lists the scans that 'resume' can carry on.", file=sys.stderr)
        return INTERRUPTED
    finally:
        if bench is not None:
            bench.close()


def _print(text: str):
    """Print, and accept that the reader leaves early, as ``head`` does."""
    try:
        print(text, flush=True)
    except OSError as exc:
        if exc.errno not in (errno.EPIPE, errno.EINVAL):  # EINVAL: the same thing on Windows
            raise
        # Python would try again when it exits, and end with code 120
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _fail(exc: Exception, code: int) -> int:
    text = re.sub("|".join(TOOLS), lambda match: f"'{TOOLS[match[0]]}'", clean(str(exc), 2000))
    print(f"ceserver: {text}", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
