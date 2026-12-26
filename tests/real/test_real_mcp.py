"""One MCP session over stdio, down to a real ceserver. See test_real.py."""
import json
import os
import sys

import pytest

for _needed in ("mcp", "numpy", "capstone", "elftools", "defusedxml"):
    pytest.importorskip(_needed)

import anyio  # noqa: E402
from mcp import Client, StdioServerParameters  # noqa: E402
from test_real import CESERVER_DIR, PORT, start, stop, tell  # noqa: E402

pytestmark = pytest.mark.skipif(not CESERVER_DIR, reason="CESERVER_DIR is not set")


def test_whole_session(tmp_path):
    process, target = start(PORT + 2)
    audit = tmp_path / "audit.jsonl"
    parameters = StdioServerParameters(command=sys.executable, env=dict(os.environ), args=[
        "-m", "ceserver_api.mcp_server", "--host", f"127.0.0.1:{PORT + 2}", "--allow-process", str(target.pid),
        "--allow-write", "--allow-alloc", "--allow-protect", "--allow-debug", "--audit-log", str(audit)])

    async def main():
        async with Client(parameters) as client:
            async def call(tool, **arguments):
                result = await client.call_tool(tool, arguments)
                assert not result.is_error, result.content
                return result.structured_content

            assert (await call("connect"))["server"] == "CHEATENGINE Network 2.3"
            assert target.pid in [row[0] for row in (await call("list_processes", name="ce_target"))["rows"]]
            assert (await call("open_process", pid=target.pid))["architecture"] == "x86_64"
            assert (await call("list_modules", name="ce_target"))["total"] == 1
            assert (await call("list_regions", writable=True))["total"] > 3
            text = await call("read_memory", address=target.utf8, type="utf8", count=64)
            assert text["text"] == "héllo ceserver" and "notice" in text
            chain = await call("resolve_pointer", base=target.root, offsets=[16, 16, 24], type="uint32")
            assert chain["value"]["values"] == [777]
            scan = await call("scan_pattern", pattern="4B 00 ?? 04 C3 03 FE 1A", start=hex(target.area),
                              end=hex(target.area + target.area_size))
            assert [int(row[0], 16) - target.area for row in scan["rows"]] == [100, 20477, target.area_size - 8]

            await call("write_memory", address=target.score, type="int32", value=54321)
            scan = await call("scan_value", type="int32", operator="eq", value=54321)
            assert hex(target.score) in [row[0] for row in scan["rows"]]
            await call("write_memory", address=target.score, type="int32", value=54000)
            scan = await call("refine_scan", scan_id=scan["scan_id"], operator="decreased")
            assert scan["rows"][0][:2] == [hex(target.score), 54000] and scan["rows"][0][2].startswith("ce_target+0x")

            trace = await call("trace_breakpoint", address=target.watched, kind="write", max_hits=3)
            assert trace["hits"] == 3 and trace["rows"][0][1].startswith("ce_target!touch")
            assert trace["rows"][0][3:] == [3, [target.workers[0]]]
            block = await call("allocate_memory", size=4096)
            await call("change_protection", address=block["address"], size=4096, protection="r")
            await call("free_memory", address=block["address"])
            assert (await call("read_memory", address=target.score, type="int32"))["values"] == [54000]

    try:
        anyio.run(main)
        steps = [json.loads(line)["step"] for line in audit.read_text(encoding="utf-8").splitlines()]
        assert steps.count("start") == steps.count("done") == 6 and "failed" not in steps
        assert tell(process, b"+") == 54005  # still alive and well
    finally:
        stop(process)
