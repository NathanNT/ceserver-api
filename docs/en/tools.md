# Analysis tools

[Français](../fr/tools.md)

These modules need the `tools` extra: numpy, [Capstone](https://www.capstone-engine.org) (BSD), [pyelftools](https://github.com/eliben/pyelftools) (public domain) and [defusedxml](https://github.com/tiran/defusedxml) (PSF licence).

```bash
pip install "ceserver-api[tools] @ git+https://github.com/NathanNT/ceserver-api"
```

In the examples, `client` is a `CEServerClient` with an open process.

## Searches: `ceserver_api.search`

`Search` writes its state to a directory instead of memory. It can start from an unknown value, stop half-way, and be opened again by another program while the process still runs.

```python
from ceserver_api.search import Search

search = Search.create("health-search", client, "int32")   # writable memory; also start, end, alignment...
search.first("unknown")            # or eq, gt, lt, between
search.next("decreased")           # the same, ne, changed, unchanged, increased, increased_by, decreased_by
search.next("eq", 95)
search.results(limit=20)           # [(address, value), ...]
search.undo()                      # back one step
search.delete()                    # removes its files
```

With `time_limit=5`, a step that takes longer stops with `search.pending` set: `search.resume()` carries on. `Search.open(directory, client)` opens it again.

A step stops when less than 1 GiB is free on the disk, and can be resumed. A search that starts from an unknown value takes about as much disk space as the memory it covers, except for zeros. See [measured speed](../../benchmarks/README.md): about 450 MiB per second on one computer.

`Snapshot.capture("before.cesnap", client)` saves memory in a compressed file. `Snapshot("before.cesnap").diff(client)`, or `.diff(another_snapshot)`, lists what changed.

`group_search(client, [("int32", 100), ("float", 1.5)], window=64)` finds several known values close to each other, such as the fields of one object.

Search directories and snapshots hold copies of the program's memory. Delete them when you are done.

## Addresses that last: `ceserver_api.addresses`, `pointers`, `code`

An address expression is written `libgame.so+0x1234`, or `[[libgame.so+0x10]+0x8]+0x4` to follow pointers: `AddressExpression.parse(text).resolve(client)`. When two modules share a file name, give the full path. A library stored inside an APK is written `base.apk@0x12000+0x1234`, after its place in the file; this has not been tried on a phone.

```python
from ceserver_api.pointers import PointerScan, pointer_scan

scan = pointer_scan(client, address, max_depth=5, max_offset=2048)
scan.save("health.json")
# Restart the program, find the new address by other means, then keep the paths that lead there
scan = PointerScan.load("health.json").rescan(client, new_address)
print(scan.paths[0])
```

Most paths are coincidences until a restart has confirmed them. The list of pointers is kept in memory: 16 bytes for each one found.

A signature finds code or a global variable again in another build:

```python
from ceserver_api.code import make_data_signature, make_signature

signature = make_signature(client, function_address)       # the start of a function
signature = make_data_signature(client, global_address)    # an instruction that uses this global
address = signature.find(client)                           # in the new build
```

The bytes a new build changes are left out: distances to functions and globals, and with `loose=True` small constants and structure offsets as well. `find` fails unless there is exactly one match. A function that has itself changed near its start needs a new signature. ARM64 signatures have only been checked on made-up code.

## Understanding memory: `symbols`, `structures`, `code`, `tracing`

```python
from ceserver_api.symbols import Symbols
from ceserver_api.structures import guess_structure
from ceserver_api.code import disassemble, find_references
from ceserver_api.tracing import trace_accesses

symbols = Symbols(client)
symbols.find("malloc", "libc.so.6")          # an address
symbols.describe(address)                    # "libc.so.6!malloc+0x12"

guess = guess_structure(client, [player_1, player_2], 128)   # two instances give a better guess
guess.compare(client, [player_1, player_2])  # (field, values, all equal)
print(guess.to_c())

for instruction in disassemble(client, address, 20):
    print(hex(instruction.address), instruction.text)

trace = trace_accesses(client, address)      # attaches a debugger, then detaches
print([(symbols.describe(a.address), a.instruction.text, a.hits) for a in trace.accesses])
```

- Symbols come from the module's file, downloaded through `ceserver`. Only files of loaded modules can be asked for. C++ names stay mangled. Libraries inside an APK have none here.
- A guessed structure is a starting point: each field has a `reason` and a `confidence`. Correct it, then save it in a project.
- On x86, a data breakpoint stops after the access. The instruction shown is the one before, found by disassembling backwards: very likely, not certain.

## Projects and Cheat Engine tables: `project`, `cheat_table`

```python
from ceserver_api.project import Entry, Project

project = Project("My game")
project.add(Entry("Health", "[[libgame.so+0x10]+0x8]+0x4", "int32", notes="checked after a restart"))
project.save("game.json")
for live in Project.load("game.json").read(client):
    print(live.entry.name, live.value)
```

An entry may carry the signature of the module address it starts from (`signature.to_dict()`). After an update of the program, `project.relocate(client)` corrects those entries and reports what moved.

`import_table(path)` and `export_table(project, path)` read and write Cheat Engine's `.CT` files. An imported table is treated as untrusted: scripts are listed in `table.scripts`, and neither run nor kept; document type declarations are refused; sizes and depth are limited. Entries that cannot be represented (bits, custom types, computed addresses) are listed in `table.skipped` with the reason.
