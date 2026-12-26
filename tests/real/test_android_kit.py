"""The Android kit, with this machine in the place of the phone.

Same sources, compiler, options and checks as on a phone, but for x86-64. Needs
CESERVER_DIR (as a sign that real tests are wanted) and ziglang.
"""
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("ziglang")
pytest.importorskip("numpy")

ROOT = Path(__file__).parents[2]
pytestmark = pytest.mark.skipif(not os.environ.get("CESERVER_DIR"), reason="CESERVER_DIR is not set")

spec = importlib.util.spec_from_file_location("kit", ROOT / "android-kit" / "kit.py")
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)


class Machine(kit.Phone):
    machine = "x86-64"
    folder = f"/tmp/ceserver-kit-{os.getpid()}"

    def __init__(self):
        super().__init__(None)
        self.prefix = [] if sys.platform != "win32" else [
            "wsl", "-d", os.environ.get("CESERVER_WSL", "Ubuntu-24.04"), "-u",
            os.environ.get("CESERVER_WSL_USER", "nobody"), "--exec"]

    def shell(self, command):
        command = command.replace("getprop", "echo")
        return subprocess.run([*self.prefix, "sh", "-c", command], check=True, capture_output=True, text=True).stdout.strip()

    def push(self, file, name):
        path = Path(file).as_posix()
        if sys.platform == "win32":
            path = f"/mnt/{path[0].lower()}{path[2:]}"
        self.shell(f"cp '{path}' {self.folder}/{name}")

    def connect(self):
        pass

    disconnect = connect

    def start(self, command, **options):
        return subprocess.Popen([*self.prefix, "sh", "-c", command], **options)


def test_the_whole_kit(tmp_path):
    kit.compile_all("x86_64-linux-musl", tmp_path)
    machine = Machine()
    report = kit.run_on_phone(machine, binaries=tmp_path, output=tmp_path / "report.json")
    assert {name: result for name, result in report["results"].items() if result != "ok"} == {}
    assert len(report["results"]) == 14
    assert machine.shell(f"ls -d {machine.folder} 2>/dev/null || echo gone") == "gone"
