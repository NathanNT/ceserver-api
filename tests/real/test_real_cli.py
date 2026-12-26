"""An investigation from a terminal, down to a real ceserver. See test_real.py."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

for _needed in ("numpy", "capstone", "elftools", "defusedxml"):
    pytest.importorskip(_needed)

from test_real import CESERVER_DIR, PORT, start, stop  # noqa: E402

pytestmark = pytest.mark.skipif(not CESERVER_DIR, reason="CESERVER_DIR is not set")
ROOT = Path(__file__).parents[2]


def test_from_an_unknown_value_to_a_new_build(tmp_path):
    port = PORT + 12
    process, target = start(port, "quest")

    def ceserver(*arguments, code=0):
        result = subprocess.run(
            [sys.executable, "-m", "ceserver_api.cli", *arguments, "--json", "--host", f"127.0.0.1:{port}",
             "-p", str(target.pid), "--allow-process", "ce_target", "--workspace", str(tmp_path / "work")],
            capture_output=True, text=True, encoding="utf-8", env={**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT), *sys.path]), "PYTHONIOENCODING": "utf-8"})
        assert result.returncode == code, result.stderr
        return json.loads(result.stdout) if code == 0 else result.stderr

    def play(command):
        process.stdin.write(command + b"\n")
        process.stdin.flush()
        return process.stdout.readline()

    try:
        scan = ceserver("scan", "int32", "unknown")["scan_id"]
        play(b"h 7")
        ceserver("refine", scan, "decreased_by", "7")
        assert [hex(target.health), 173] in [row[:2] for row in ceserver("results", scan)["rows"]]
        assert ceserver("structure", hex(target.stats), hex(target.other_stats), "--size", "48", "--save", "stats")
        assert ceserver("symbol", "hurt")["rows"][0] == ["hurt", hex(target.hurt)]
        assert ceserver("disassemble", hex(target.hurt))["start"] == "ce_target!hurt"
        paths = ceserver("pointers", "health", hex(target.health))["paths"]
        path = next(p for p in paths if p.startswith("[[[") and p.endswith("+0x10]+0x8]"))
        signed = ceserver("sign", hex(target.world))
        (tmp_path / "world.json").write_text(json.dumps(signed))
        ceserver("save", "Health", path, "int32", "--signature", str(tmp_path / "world.json"))
        assert "--allow-write" in ceserver("write", path, "int32", "99", code=1)
        ceserver("write", path, "int32", "99", "--allow-write")
        assert play(b"h 0").split()[0] == b"99"
        trace = ceserver("trace", hex(target.x), "write", "--hits", "3", "--allow-debug")
        assert trace["rows"][0][1].startswith("ce_target!walk")
    finally:
        stop(process)

    process, target = start(port, "quest2")  # another build: everything has moved
    try:
        assert "Unknown scan" in ceserver("results", scan, code=1)
        assert ceserver("relocate")["rows"][0][1] == "Health"
        entry = ceserver("entries")["rows"][0]
        assert entry[5:7] == [hex(target.health), 180]
        ceserver("export", str(tmp_path / "quest.CT"))
        assert ceserver("import", str(tmp_path / "quest.CT"))["entries"] == 1
    finally:
        stop(process)
    assert "ceserver:" in ceserver("modules", code=4)
