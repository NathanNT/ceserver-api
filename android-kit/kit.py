"""Test ceserver-api on an Android phone, with a program made for it.

    python android-kit/kit.py build       compile ceserver and the test program for ARM64
    python android-kit/kit.py run         copy them to the phone, test, stop and remove everything
    python android-kit/kit.py check FILE  read the header of a compiled file

``build`` needs git and ``pip install ziglang`` (a compiler, 100 MB): no Android
NDK. ``run`` needs adb, one phone with USB debugging, and ``pip install -e ".[tools]"``.
See android-kit/README.md. Nothing here has been run on a phone yet.
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORK = HERE / "build"
CHEAT_ENGINE = ("https://github.com/cheat-engine/cheat-engine.git", "ec45d5f47f92a239ba0bf51ec5d04a7509c3fd37")
ZLIB = ("https://github.com/madler/zlib.git", "51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf")  # 1.3.1
SERVER_FILES = ("api", "ceserver", "ceservertest", "context", "extensionfunctions", "extensionloader", "native-api",
                "options", "porthelp", "symbols", "threads")
ZLIB_FILES = ("adler32", "compress", "crc32", "deflate", "inffast", "inflate", "inftrees", "trees", "uncompr", "zutil")
TARGET = "aarch64-linux-musl"
PHONE = "/data/local/tmp/ceserver-kit"
PORT = 27738  # not the usual one: a ceserver may be running already


def run(*command, **options) -> subprocess.CompletedProcess:
    print("  $", " ".join(map(str, command)))
    return subprocess.run(list(map(str, command)), check=True, **options)


# Build

def fetch(source: tuple[str, str], folder: Path, only: str | None = None, patch: Path | None = None):
    """Exactly one commit: its hash is what guarantees the content."""
    if (folder / ".done").exists():
        return
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    run("git", "init", "-q", cwd=folder)
    run("git", "config", "core.autocrlf", "false", cwd=folder)
    run("git", "remote", "add", "origin", source[0], cwd=folder)
    if only:
        run("git", "sparse-checkout", "set", "--cone", only, cwd=folder)
    run("git", "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", source[1], cwd=folder)
    run("git", "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD", cwd=folder)
    if patch:
        run("git", "apply", patch, cwd=folder)
    # Last: an interrupted preparation must start again
    (folder / ".done").touch()


def compile_all(target: str = TARGET, out: Path = WORK / "bin", programs: tuple[str, ...] = ("target", "quest")):
    fetch(ZLIB, WORK / "zlib")
    fetch(CHEAT_ENGINE, WORK / "cheat-engine", "Cheat Engine/ceserver", ROOT / "patches" / "ceserver-detach.patch")
    server, zlib = WORK / "cheat-engine" / "Cheat Engine" / "ceserver", WORK / "zlib"
    out.mkdir(exist_ok=True)
    compiler = [sys.executable, "-m", "ziglang", "cc", "-target", target, "-static", "-O2"]
    # port.h also keeps ceserver on the phone itself: the test opens nothing to the network
    run(*compiler, "-w", "-Wno-implicit-function-declaration", "-Wno-int-conversion",
        "-Wno-incompatible-function-pointer-types", "-Doff64_t=off_t", "-D_GNU_SOURCE", "-D_LARGEFILE64_SOURCE",
        "-include", HERE / "port.h", f"-I{HERE / 'include'}", f"-I{server}", f"-I{zlib}",
        *(server / f"{n}.c" for n in SERVER_FILES), *(zlib / f"{n}.c" for n in ZLIB_FILES),
        "-pthread", "-o", out / "ceserver")
    for name in programs:  # placed anywhere in memory, as Android requires of its own
        run(*compiler, "-fPIE", "-static-pie", ROOT / "tests" / "real" / f"{name}.c", "-pthread", "-o", out / name)
    for name in ("ceserver", *programs):
        print(f"{out / name}: {describe(out / name)}")


def describe(path: Path) -> str:
    head = path.read_bytes()[:64]
    if head[:4] != b"\x7fELF":
        return "not an ELF file"
    kinds = {40: "ARM", 62: "x86-64", 183: "ARM64"}
    machine = int.from_bytes(head[18:20], "little")
    return f"{kinds.get(machine, machine)}, {'64' if head[4] == 2 else '32'} bits, {path.stat().st_size / 2 ** 20:.1f} MiB"


# Run

class Phone:
    folder = PHONE
    machine = "ARM64"

    def __init__(self, serial: str | None):
        self.base = ["adb"] + (["-s", serial] if serial else [])

    def adb(self, *arguments, **options):
        return run(*self.base, *arguments, **options)

    def shell(self, command: str) -> str:
        return self.adb("shell", command, capture_output=True, text=True).stdout.strip()

    def push(self, file: Path, name: str):
        self.adb("push", file, f"{self.folder}/{name}", stdout=subprocess.DEVNULL)

    def connect(self):
        """Make the phone's port reachable from this computer, through USB."""
        self.adb("forward", f"tcp:{PORT}", f"tcp:{PORT}", stdout=subprocess.DEVNULL)

    def disconnect(self):
        self.adb("forward", "--remove", f"tcp:{PORT}")

    def start(self, command: str, **options) -> subprocess.Popen:
        return subprocess.Popen([*self.base, "shell", "-T", command], **options)


def start_program(phone: Phone, name: str) -> tuple[subprocess.Popen, dict]:
    process = phone.start(f"exec {phone.folder}/{name}", stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    line = process.stdout.readline()
    if not line:
        raise RuntimeError(f"{name} did not start on the phone")
    return process, json.loads(line)


def tests(client, target: dict, quest_client, quest: dict, machine: str) -> list[tuple[str, callable]]:
    """Name and body of each check. They only read and change the two test programs."""
    import tempfile

    from ceserver_api import Architecture, BreakpointType, PageProtection
    from ceserver_api.code import disassemble, make_data_signature, make_signature
    from ceserver_api.pointers import pointer_scan
    from ceserver_api.search import Search
    from ceserver_api.structures import guess_structure
    from ceserver_api.tracing import trace_accesses

    def equal(found, expected):
        assert found == expected, f"found {found!r} instead of {expected!r}"

    def alive():
        before = client.read_uint32(target["ticks"])
        time.sleep(0.5)
        assert client.read_uint32(target["ticks"]) - before > 20, "the program is stopped"

    def identity():
        equal(client.get_architecture(), Architecture.ARM64 if machine == "ARM64" else Architecture.X86_64)
        equal(client.pointer_size, 8)
        assert target["workers"][0] in client.enumerate_threads()

    def values():
        base = target["known"]
        equal(client.read_int32(base + 8), -123456789)
        equal(client.read_uint64(base + 24), 12345678901234567890)
        equal(client.read_double(base + 40), 2.718281828459045)
        equal(client.read_str(target["utf8"]), "héllo ceserver")
        equal(client.read_str(target["utf16"], unicode=True), "Widé中")

    def pointers():
        equal(client.resolve_pointer(target["root"], [16, 16, 24]), target["third_value"])

    def large_reads():
        data = client.read_bytes(target["area"], target["area_size"])
        equal(len(data), target["area_size"])
        equal(client.read_bytes(target["area"], 1 << 20, compress=1), data[:1 << 20])

    def patterns():
        for method in ("server", "client"):
            found = client.aob_scan("4B 00 ?? 04 C3 03 FE 1A", start=target["area"],
                                    end=target["area"] + target["area_size"], method=method)
            equal([a - target["area"] for a in found], [100, 20477, target["area_size"] - 8])

    def searching():
        with tempfile.TemporaryDirectory() as folder:
            search = Search.create(Path(folder) / "s", client, "int32")
            client.write_int32(target["score"], 31337)
            search.first("unknown")
            client.write_int32(target["score"], 31330)
            search.next("decreased_by", 7)
            assert target["score"] in [a for a, _ in search.results(limit=1000)]

    def writing():
        client.write_bytes(target["area"] + 8192, b"written", verify=True)
        alive()

    def allocation():
        address = client.alloc(4096, PageProtection.READWRITE, use_extension=False)
        client.write_bytes(address, b"hello", verify=True)
        alive()

    def registers():
        context = client.get_thread_context(target["workers"][0])
        assert client.query_region(context.instruction_pointer).executable
        alive()

    def breakpoints():
        with client.debug() as session:
            print(f"    breakpoints {session.max_breakpoints}, watchpoints {session.max_watchpoints}")
            session.set_breakpoint(target["touch"], BreakpointType.EXECUTE)
            event = session.wait_event(3)
            assert event and event.address, f"no hit: {event}"
        alive()

    def watchpoints():
        trace = trace_accesses(client, target["watched"], BreakpointType.WRITE, 4, max_hits=3)
        assert trace.hits, "no hit"
        print("   ", trace.accesses[0].instruction)
        alive()

    def signatures():
        for name, make in (("hurt", make_signature), ("difficulty", make_data_signature)):
            equal(make(quest_client, quest[name]).find(quest_client), quest[name])
        equal(disassemble(quest_client, quest["hurt"], 4)[0].address, quest["hurt"])

    def paths():
        scan = pointer_scan(quest_client, quest["gold"], max_depth=3, max_offset=256)
        assert scan.paths, "no path"

    def structures():
        guess = guess_structure(quest_client, [quest["stats"], quest["other_stats"]], 48)
        equal([f.type for f in guess.fields], ["int32", "int32", "float", "int32", "double", "text"])

    return [(f.__name__, f) for f in (identity, values, pointers, large_reads, patterns, searching, writing, signatures,
                                      paths, structures, registers, allocation, breakpoints, watchpoints)]


def run_on_phone(phone: Phone, use_root: bool = False, keep: bool = False, binaries: Path = WORK / "bin",
                 output: Path = HERE / "report.json") -> dict:
    """Run every check. Returns the report, also written to *output*."""
    sys.path.insert(0, str(ROOT))
    from ceserver_api import CEServerClient, __version__
    for name in ("ceserver", "target", "quest"):
        if not (binaries / name).exists():
            sys.exit("Run 'build' first")
    report = {"version": __version__, "computer": platform.platform(), "root": use_root,
              "android": phone.shell("getprop ro.build.version.release"), "kernel": phone.shell("uname -r"),
              "model": phone.shell("getprop ro.product.model"), "results": {}}
    programs, server = [], None
    forwarded = False
    try:
        phone.shell(f"mkdir -p {phone.folder}")
        for name in ("ceserver", "target", "quest"):
            phone.push(binaries / name, name)
        phone.shell(f"chmod 755 {phone.folder}/ceserver {phone.folder}/target {phone.folder}/quest")
        phone.connect()
        forwarded = True
        command = f"exec {phone.folder}/ceserver -p {PORT}"
        server = phone.start(f"su -c '{command}'" if use_root else command,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        programs = [start_program(phone, name) for name in ("target", "quest")]
        time.sleep(1)
        with CEServerClient(port=PORT, timeout=30) as client, CEServerClient(port=PORT, timeout=30) as other:
            client.open_process(programs[0][1]["pid"])
            other.open_process(programs[1][1]["pid"])
            for name, check in tests(client, programs[0][1], other, programs[1][1], phone.machine):
                began = time.monotonic()
                try:
                    check()
                    outcome = "ok"
                except Exception as exc:
                    traceback.print_exc()
                    outcome = f"{type(exc).__name__}: {exc}"
                    for each, (_, truth) in ((client, programs[0]), (other, programs[1])):
                        if not each.connected:
                            each.connect()
                            each.open_process(truth["pid"])
                report["results"][name] = outcome
                print(f"{'ok    ' if outcome == 'ok' else 'FAILED'} {name} ({time.monotonic() - began:.1f} s)")
    finally:
        for process, truth in programs:
            process.stdin.close()
            try:
                process.wait(5)
            except subprocess.TimeoutExpired:
                process.kill()
        if server is not None:
            # By its full path, so that no other ceserver can be hit
            kill = f"for p in $(pidof ceserver); do [ \"$(readlink /proc/$p/exe)\" = {phone.folder}/ceserver ] && kill $p; done; true"
            phone.shell(f"su -c '{kill}'" if use_root else kill)
            server.terminate()
        if forwarded:
            phone.disconnect()
        if not keep:
            folder = phone.folder
            phone.shell(f"rm -f {folder}/ceserver {folder}/target {folder}/quest; rmdir {folder}")
        output.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"Report: {output}")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("build", "run", "check"))
    parser.add_argument("file", nargs="?", type=Path)
    parser.add_argument("--serial", help="which phone, as listed by 'adb devices'")
    parser.add_argument("--root", action="store_true", help="run ceserver as root, on a rooted phone")
    parser.add_argument("--keep", action="store_true", help="leave the files on the phone")
    options = parser.parse_args()
    if options.action == "build":
        compile_all()
    elif options.action == "check":
        print(describe(options.file))
    else:
        if shutil.which("adb") is None:
            sys.exit("adb was not found: install Android's platform-tools")
        phone = Phone(options.serial)
        if "arm64" not in phone.shell("getprop ro.product.cpu.abi"):
            sys.exit("This kit is for 64-bit ARM phones")
        results = run_on_phone(phone, options.root, options.keep)["results"].values()
        sys.exit(not results or any(result != "ok" for result in results))


if __name__ == "__main__":
    main()
