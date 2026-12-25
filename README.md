# ceserver-api

[Français](README.fr.md)

A Python client for `ceserver`, the network server that lets Cheat Engine work on Linux and Android processes, and an MCP server that gives an AI assistant the same access, read-only by default.

It is meant for analysing your own applications and offline games. It contains nothing to hide from, or get around, anti-cheat software.

- Processes, modules, threads, memory regions, architecture
- Typed reads and writes, strings, pointer chains, optional compression
- Byte pattern search with wildcards, value search with refinement
- Allocation, page protection, hardware breakpoints, registers
- Tested against a real `ceserver` built from upstream sources on x86-64 Linux; Android and ARM are untested

## Installation

Python 3.10 or later, 3.11 for the MCP server. Install from this repository:

```bash
pip install "ceserver-api @ git+https://github.com/NathanNT/ceserver-api"
pip install "ceserver-api[mcp] @ git+https://github.com/NathanNT/ceserver-api"   # with the MCP server
```

> The `ceserver-api` package on PyPI is maintained separately, in [juzt3/ceserver-api](https://github.com/juzt3/ceserver-api). `pip install ceserver-api` does not install the version described here.

You also need a running `ceserver` 7.6 (protocol version 6), from the Cheat Engine website or [built from source](docs/en/testing.md).

> `ceserver` has no password and no encryption, and listens on every network interface. Anyone who can reach its port controls the processes it can access. Read [Security](docs/en/security.md) before starting it.

## Quick start

```python
from ceserver_api import CEServerClient

with CEServerClient("127.0.0.1", 52736) as client:
    client.get_handle("my_game")                      # first process whose name contains this
    base = client.get_module_base("libgame.so")

    print(client.read_int32(base + 0x1234))           # None if it cannot be read
    address = client.resolve_pointer(base + 0x5678, [0x10, 0x28])   # [[base+5678]+10]+28

    for match in client.aob_scan("4B 00 ?? 04", writable=True):
        print(hex(match))

    scan = client.value_scan("int32", writable=True)
    scan.first("eq", 100)
    input("Change the value in the program, then press Enter")
    scan.next("eq", 95)
    print(scan.results())
```

Complete programs are in [`examples`](examples).

## MCP server

```bash
claude mcp add ceserver -- ceserver-mcp
codex mcp add ceserver -- ceserver-mcp
```

Tools that write, allocate, change protections or debug only exist if you ask for them when starting the server, and only for the processes you name. See [MCP server](docs/en/mcp.md).

## Documentation

- [API](docs/en/api.md)
- [MCP server](docs/en/mcp.md)
- [Security](docs/en/security.md)
- [Protocol notes and limits](docs/en/protocol.md)
- [Tests, and building ceserver](docs/en/testing.md)
- [Changes since 0.1.2](docs/en/changes.md)

## Credits

The client was rewritten in 2025 by Felipe Gatica ([juzt3](https://github.com/juzt3)), on top of the original project by [NathanNT](https://github.com/NathanNT). `ceserver` is part of [Cheat Engine](https://github.com/cheat-engine/cheat-engine), by Eric Heijnen (Dark Byte). This project is not affiliated with it.

BSD 3-Clause licence, see [LICENSE](LICENSE).
