# Tests

[Français](../fr/testing.md)

```bash
git clone https://github.com/NathanNT/ceserver-api
cd ceserver-api
pip install -e ".[mcp,test]"
pytest
```

These tests use [`fake_server.py`](../../tests/fake_server.py), written from the upstream sources without the package's own structures, and with upstream's quirks. It can split replies into small pieces, cut the connection or stop answering. `test_single_recv_truncates_and_loses_its_place` shows what version 0.1.2 did with a split reply. The MCP server is tested with the official SDK's client.

## With a real ceserver

On Linux, or on Windows through WSL. You need git, gcc, make and zlib's headers (`zlib1g-dev` on Debian and Ubuntu).

```bash
bash tests/real/build_ceserver.sh ~/ceserver-test
CESERVER_DIR=~/ceserver-test/bin pytest tests/real
```

The first line downloads the sources at a fixed commit and builds them in a new folder. On Windows, run it inside WSL, then start `pytest` in PowerShell with a Linux path:

```powershell
$env:CESERVER_DIR = "/home/me/ceserver-test/bin"; pytest tests/real
```

`CESERVER_WSL` names the distribution (default `Ubuntu-24.04`), `CESERVER_TEST_PORT` the first of three ports (default 52790).

The tests start `ceserver` as an ordinary user, bound to 127.0.0.1, next to a test program that holds known values. They only attach to that program, and stop both at the end. No system setting is changed. If WSL runs as root, the rights are dropped first, to user id 4242.
