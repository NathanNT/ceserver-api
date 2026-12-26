"""Can an agent solve real investigations with the MCP server? Tasks with known answers.

The program under study is tests/real/quest.c, run next to a real ceserver (see
docs/en/testing.md for CESERVER_DIR). The agent gets the usual tools, plus
``play`` to act in the program, ``restart_program``, and ``submit``.

    python benchmarks/agent/arena.py list
    python benchmarks/agent/arena.py scripted        # a fixed script, no model: checks the arena itself
    python benchmarks/agent/arena.py serve health    # an MCP server on stdio, for a real agent

With ``serve``, give the agent the task text printed by ``list``. The verdict
and the number of calls are appended to ``results.jsonl`` in this folder.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests" / "real")]

import anyio  # noqa: E402
from mcp import Client  # noqa: E402
from test_real import start, stop  # noqa: E402

from ceserver_api.addresses import AddressExpression  # noqa: E402
from ceserver_api.mcp_server import build_server  # noqa: E402
from ceserver_api.workbench import Config, Workbench  # noqa: E402

PORT = 27890


@dataclass
class Task:
    text: str
    #: Receives the arena and the submitted answer; returns whether it is right.
    check: Callable[[Arena, dict], bool]
    debug: bool = False


class Arena:
    """The program, a ceserver, and an MCP server connected to them."""

    def __init__(self, name: str, port: int = PORT):
        self.name, self.task, self.port = name, TASKS[name], port
        self.build = "quest"
        self.process, self.truth = start(port, self.build)
        self.bench = Workbench(Config(hosts=[("127.0.0.1", port)], processes=["ce_target"],
                                      allow_debug=self.task.debug))
        self.calls = 0
        self.restarts = 0
        self.verdict: bool | None = None
        self.server = build_server(bench=self.bench)
        self._add_tools()

    def close(self):
        self.bench.close()
        stop(self.process)

    def play(self, command: str) -> tuple[int, int]:
        self.process.stdin.write(command.encode() + b"\n")
        self.process.stdin.flush()
        return tuple(map(int, self.process.stdout.readline().split()))

    def restart(self, build: str | None = None):
        stop(self.process)
        self.build = build or self.build
        self.process, self.truth = start(self.port, self.build)
        self.restarts += 1

    def _add_tools(self):
        arena = self

        @self.server.tool()
        def play(action: str) -> dict[str, Any]:
            """Act in the game: 'hurt 10' costs Alinor some health, 'earn 5' gives them gold. Shows both after it."""
            match = re.fullmatch(r"(hurt|earn) ([0-9]{1,4})", action.strip())
            if not match:
                return {"error": "Use 'hurt N' or 'earn N'"}
            health, gold = arena.play(f"{match[1][0]} {match[2]}")
            return {"health": health, "gold": gold}

        @self.server.tool()
        def restart_program() -> str:
            """Stop the game and start it again: every heap address changes."""
            arena.restart()
            return "Restarted. Call open_process again."

        if self.name == "update":
            @self.server.tool()
            def install_update() -> str:
                """Replace the game by its next version, and start it."""
                arena.restart("quest2")
                return "Version 2 is running. Call open_process again."

        @self.server.tool()
        def submit(answer: dict[str, Any]) -> str:
            """Give the final answer, in the form the task asks for. Only one try."""
            if arena.verdict is None:
                try:
                    arena.verdict = bool(arena.task.check(arena, answer))
                except Exception:  # an answer of the wrong shape is a wrong answer
                    arena.verdict = False
            return "Recorded"


# Tasks

def _survives_restart(arena: Arena, answer: dict, field: str, build: str | None = None) -> bool:
    expression = AddressExpression.parse(answer["address"])
    if expression.module is None:
        return False
    for _ in range(2):
        arena.restart(build)
        with arena.bench.lock:
            arena.bench.connect()
            arena.bench.open_process(name="ce_target")
            if arena.bench.address(str(expression)) != getattr(arena.truth, field):
                return False
    return True


TASKS: dict[str, Task] = {
    "health": Task(
        "The process ce_target is a small game. Find where the health of Alinor is stored; it is 180 at the start. "
        "Submit {\"address\": \"0x...\"}.",
        lambda a, r: int(r["address"], 16) == a.truth.health),
    "gold_path": Task(
        "The process ce_target is a small game. Find Alinor's gold (325 at the start), and an address for it that "
        "still works after a restart. Submit {\"address\": \"a pointer path or module+offset\"}: it will be tried on "
        "two new starts.",
        lambda a, r: _survives_restart(a, r, "gold")),
    "structure": Task(
        "The process ce_target is a small game. Each character has a block of statistics with, among others, health "
        "(180 for Alinor, 95 for Bertrand), a level, a running speed, experience points and a name. Submit the offset "
        "and type of each inside this block: {\"level\": [offset, type], \"speed\": [...], \"experience\": [...], "
        "\"name\": [...]}, with types int32, float, double or text.",
        lambda a, r: {k: tuple(v) for k, v in r.items()} == {
            "level": (12, "int32"), "speed": (8, "float"), "experience": (16, "double"), "name": (24, "text")}),
    "culprit": Task(
        "The process ce_target is a small game. Find the function that lowers Alinor's health when they are hurt. "
        "Actions made with 'play' while a trace runs are not possible: work from the code instead. Submit "
        "{\"function\": \"name\"}, and {\"steps\": \"name\"} too: the function that changes the position 50 times a second.",
        lambda a, r: r == {"function": "hurt", "steps": "walk"}, debug=True),
    "update": Task(
        "The process ce_target is a small game. Its global variable 'difficulty' is an int32 of the main module. "
        "Prepare what you need, call install_update, then find the variable again without using its name in "
        "version 2. Submit {\"address\": \"module+offset\"} for version 2.",
        lambda a, r: a.build == "quest2" and _survives_restart(a, r, "difficulty")),
}


# A script instead of a model: it knows the way, and shows the tasks can be solved with the tools

async def _solve_health(call) -> dict:
    scan = await call("scan_value", type="int32", operator="eq", value=180)
    await call("play", action="hurt 7")
    scan = await call("refine_scan", scan_id=scan["scan_id"], operator="decreased_by", value=7)
    return {"address": scan["rows"][0][0]}


async def _solve_gold_path(call) -> dict:
    async def find(gold):
        scan = await call("scan_value", type="int32", operator="eq", value=gold)
        await call("play", action="earn 3")
        return (await call("refine_scan", scan_id=scan["scan_id"], operator="increased_by", value=3))["rows"][0][0]

    await call("find_pointers", address=await find(325), name="gold")
    for _ in range(3):
        await call("restart_program")
        await call("open_process", name="ce_target")
        paths = await call("check_pointers", name="gold", address=await find(325))
    return {"address": paths["paths"][0]}


async def _solve_structure(call) -> dict:
    places = []
    for health in (180, 95):
        # Health and its maximum side by side, before anyone is hurt
        found = await call("scan_group", ordered=True, window=8, values=[{"type": "int32", "value": health}] * 2)
        places.append([row[1] for row in found["rows"]])
    best = None
    for first in places[0]:
        for second in places[1]:
            table = await call("guess_structure", addresses=[first, second], size=48)
            names = [row for row in table["rows"] if row[1] == "text"]
            if names and "Alinor" in names[0]:
                best = table
    answer = {}
    for row in best["rows"]:
        offset, kind, values = int(row[0], 16), row[1], row[4:6]
        if offset < 8:
            continue
        name = {"float": "speed", "double": "experience", "text": "name", "int32": "level"}.get(kind)
        answer.setdefault(name, [offset, kind]) if any(values) else None
    return answer


async def _solve_culprit(call) -> dict:
    health = await _solve_health(call)
    # Where the position is: a float that changes all the time next to the gold
    scan = await call("scan_value", type="int32", operator="eq", value=325)
    await call("play", action="earn 3")
    scan = await call("refine_scan", scan_id=scan["scan_id"], operator="increased_by", value=3)
    trace = await call("trace_breakpoint", address=hex(int(scan["rows"][0][0], 16) + 4), kind="write", max_hits=5)
    steps = trace["rows"][0][1].split("!")[1].split("+")[0]
    # Which function of the program writes a health it has just compared with an amount?
    table = await call("guess_structure", addresses=[health["address"]], size=48)
    assert table["rows"][0][4] == 173
    for name in ("hurt", "earn", "walk", "main"):
        found = await call("find_symbol", name=name)
        code = await call("disassemble", address=found["rows"][0][1], count=16)
        text = " ".join(row[2] for row in code["rows"])
        if "sub" in text and "imul" in text:
            return {"function": name, "steps": steps}
    raise RuntimeError("not found")


async def _solve_update(call) -> dict:
    found = await call("find_symbol", name="difficulty")
    signed = await call("make_signature", address=found["rows"][0][1])
    await call("add_entry", name="difficulty", address=signed["module"], type="int32", signature=signed["signature"])
    await call("install_update")
    await call("open_process", name="ce_target")
    moved = await call("relocate_entries")
    return {"address": moved["rows"][0][3]}


SOLUTIONS = {"health": _solve_health, "gold_path": _solve_gold_path, "structure": _solve_structure,
             "culprit": _solve_culprit, "update": _solve_update}


def run_scripted(name: str, port: int = PORT) -> dict[str, Any]:
    arena = Arena(name, port)
    size = 0
    began = time.monotonic()

    async def main():
        nonlocal size
        async with Client(arena.server) as client:
            async def call(tool, **arguments):
                nonlocal size
                arena.calls += 1
                result = await client.call_tool(tool, arguments)
                text = "".join(block.text for block in result.content)
                size += len(text)
                if result.is_error:
                    raise RuntimeError(f"{tool}: {text}")
                return result.structured_content or {}

            await call("connect")
            await call("open_process", name="ce_target")
            await call("submit", answer=await SOLUTIONS[name](call))

    try:
        anyio.run(main)
        return {"task": name, "agent": "scripted", "solved": arena.verdict, "calls": arena.calls,
                "characters_read": size, "seconds": round(time.monotonic() - began, 1)}
    finally:
        arena.close()


def serve(name: str):
    arena = Arena(name)
    began = time.monotonic()
    original = arena.server.call_tool

    async def counted(*args, **kwargs):
        arena.calls += 1
        return await original(*args, **kwargs)

    arena.server.call_tool = counted
    try:
        arena.server.run()
    finally:
        with open(HERE / "results.jsonl", "a", encoding="utf-8") as file:
            file.write(json.dumps({"task": name, "agent": "?", "solved": arena.verdict, "calls": arena.calls,
                                   "seconds": round(time.monotonic() - began)}) + "\n")
        arena.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("list", "scripted", "serve"))
    parser.add_argument("task", nargs="?", choices=TASKS)
    options = parser.parse_args()
    if options.action == "list":
        for name, task in TASKS.items():
            print(f"{name}\n  {task.text}\n")
    elif options.action == "serve":
        if options.task is None:
            parser.error("name the task to serve")
        serve(options.task)
    else:
        print("| Task | Solved | Calls | Characters read | Time |\n| --- | --- | --- | --- | --- |")
        for name in [options.task] if options.task else TASKS:
            r = run_scripted(name)
            print(f"| {name} | {'yes' if r['solved'] else 'NO'} | {r['calls']} | {r['characters_read']:,} | {r['seconds']} s |")


if __name__ == "__main__":
    main()
