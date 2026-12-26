"""Options shared by the ``ceserver`` and ``ceserver-mcp`` commands."""
from __future__ import annotations

import argparse
import logging
import os
from contextlib import contextmanager

from .workbench import DEFAULT_PORT, Config

LOOPBACK = {"127.0.0.1", "localhost"}


def parse_host(text: str) -> tuple[str, int]:
    name, separator, port = text.rpartition(":")
    if not separator:
        name, port = text, str(DEFAULT_PORT)
    if not name or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError(f"expected HOST or HOST:PORT, not {text!r}")
    return name, int(port)


def add_options(parser: argparse.ArgumentParser, *, assistant: bool = True):
    """*assistant*: also what only the MCP server has, some tools and the size of answers."""
    parser.add_argument("--host", action="append", type=parse_host, metavar="HOST[:PORT]",
                        help="ceserver that may be connected to; repeatable (default 127.0.0.1:52736)")
    parser.add_argument("--workspace", metavar="FOLDER",
                        help="where the project, searches and snapshots are kept; they hold copies of the "
                             "program's memory (default: a temporary folder, removed at the end)")
    parser.add_argument("--allow-process", action="append", default=[], metavar="NAME|PATH|PID",
                        help="only these processes may be opened: exact name, full path of the executable, or "
                             "pid; repeatable; required by the options below")
    changes = parser.add_argument_group("options that let a process be changed")
    changes.add_argument("--allow-write", action="store_true", help="writing memory")
    if assistant:
        changes.add_argument("--allow-alloc", action="store_true", help="allocating and freeing memory")
        changes.add_argument("--allow-protect", action="store_true", help="changing page protections")
    changes.add_argument("--allow-debug", action="store_true", help="breakpoints and registers")
    changes.add_argument("--audit-log", metavar="FILE",
                         help="append a JSON line per change to this file (always sent to stderr as well)")
    limits = parser.add_argument_group("limits")
    if assistant:
        limits.add_argument("--max-items", type=int, default=Config.max_items,
                            help="items per page (default %(default)s)")
        limits.add_argument("--max-read", type=int, default=Config.max_read,
                            help="bytes per read or write (default %(default)s)")
    limits.add_argument("--scan-seconds", type=float, default=Config.scan_seconds,
                        help="time given to a scan before it pauses (default %(default)s)")
    limits.add_argument("--timeout", type=float, default=Config.timeout,
                        help="seconds to wait for ceserver (default %(default)s)")


def read_options(parser: argparse.ArgumentParser, options: argparse.Namespace) -> Config:
    max_items = getattr(options, "max_items", Config.max_items)
    max_read = getattr(options, "max_read", Config.max_read)
    if min(max_items, options.scan_seconds, options.timeout) <= 0:
        parser.error("limits must be positive")
    if max_read < 16:
        parser.error("--max-read must be at least 16")
    config = Config(
        hosts=options.host or [("127.0.0.1", DEFAULT_PORT)], processes=options.allow_process,
        allow_write=options.allow_write, allow_alloc=getattr(options, "allow_alloc", False),
        allow_protect=getattr(options, "allow_protect", False),
        allow_debug=options.allow_debug, workspace=options.workspace, max_items=max_items,
        max_read=max_read, scan_seconds=options.scan_seconds, timeout=options.timeout,
        audit_log=options.audit_log)
    try:
        config.validate()
    except ValueError as exc:
        parser.error(str(exc))
    return config


@contextmanager
def private_files():
    """Files created meanwhile can be read by their owner only: they hold memory contents.

    Applies to the whole program, hence to commands and not to the library. No
    effect on Windows, where new files follow the rights of their folder.
    """
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


def warn_about_hosts(config: Config):
    for host, port in config.hosts:
        if host not in LOOPBACK:
            logging.getLogger("ceserver_api").warning(
                "%s:%s is not on this machine. ceserver has neither authentication nor encryption: "
                "prefer an SSH tunnel or adb forward", host, port)
