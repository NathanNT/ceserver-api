"""Framing: fragmented replies, disconnections, timeouts, threads."""
import logging
import subprocess
import sys
import threading

import pytest
from fake_server import PAGE, FakeProcess, FakeRegion, FakeServer

from ceserver_api import (
    CEConnectionError, CEServerClient, CETimeoutError, NotConnectedError, OpenProcessError, ProtocolError,
)

BASE = 0x7F00_0000_0000
DATA = bytes(i * 31 % 251 for i in range(64 * PAGE))


def process():
    return FakeProcess(regions=[FakeRegion(BASE, DATA)],
                       modules=[(BASE, 0, 4096, 0, b"/usr/lib/libgame.so"), (2 ** 64 - PAGE, 1, 1, 0, b"[vdso]")])


class SingleRecvClient(CEServerClient):
    """Version 0.1.2 took whatever one recv() returned for the whole reply."""

    def _recv_exact(self, size):
        return self._sock.recv(size)


def test_single_recv_truncates_and_loses_its_place():
    with FakeServer([process()], fragment=1000) as server:
        client = SingleRecvClient(port=server.port)
        client.connect()
        client.open_process(1234)
        data = client.read_bytes(BASE, 32 * PAGE)
        assert len(data) < 32 * PAGE  # truncated ...
        with pytest.raises(ProtocolError):  # ... then leftovers are taken for the next reply
            client.read_int32(BASE)


def test_exact_reads_survive_the_same_fragments():
    with FakeServer([process()], fragment=1000) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        assert client.read_bytes(BASE, 32 * PAGE) == DATA[:32 * PAGE]
        assert client.read_int32(BASE) == int.from_bytes(DATA[:4], "little", signed=True)


@pytest.mark.parametrize("fragment", [1, 3, 7])
def test_every_reply_survives_tiny_fragments(fragment):
    with FakeServer([process()], fragment=fragment) as server, CEServerClient(port=server.port) as client:
        assert client.server_version == 6
        assert [p.name for p in client.enumerate_processes()] == ["game"]
        client.open_process(1234)
        assert [(m.name, m.size) for m in client.enumerate_modules()] == [("libgame.so", 4096)]
        assert [r.base for r in client.enumerate_regions()] == [BASE]
        assert client.enumerate_threads() == [1234]
        assert client.read_bytes(BASE, 300, compress=6) == DATA[:300]
        assert client.write_int32(BASE, 5).written == 4
        assert client.get_option_value("optMSO") == "2"
        assert client.read_int32(BASE) == 5


@pytest.mark.parametrize("cut_after", [2, 5, 20])
def test_disconnection_while_connecting(cut_after):
    with FakeServer([process()], cut_after=cut_after) as server:
        client = CEServerClient(port=server.port)
        with pytest.raises(CEConnectionError, match="closed the connection"):
            client.connect()
        assert not client.connected


def test_disconnection_in_the_middle_of_a_read():
    with FakeServer([process()], cut_after=5000) as server:
        client = CEServerClient(port=server.port)
        client.connect()
        client.open_process(1234)
        with pytest.raises(CEConnectionError):
            client.read_bytes(BASE, 8192)
        assert not client.connected
        with pytest.raises(NotConnectedError):
            client.read_bytes(BASE, 4)
        client.disconnect()  # harmless


def test_timeout_closes_the_connection_and_connect_recovers():
    with FakeServer([process()], stall_on=45) as server:
        client = CEServerClient(port=server.port, timeout=0.2)
        client.connect()
        with pytest.raises(CETimeoutError):
            client.is_android()
        with pytest.raises(NotConnectedError):
            client.is_android()
        client.connect()
        client.open_process(1234)
        assert client.read_bytes(BASE, 4) == DATA[:4]
        client.disconnect()


def test_commands_before_connecting():
    client = CEServerClient(port=1)
    for call in (client.get_version, client.is_android, client.enumerate_processes,
                 lambda: client.read_int32(1), lambda: client._send_command(0)):
        with pytest.raises(NotConnectedError):
            call()
    client.disconnect()


def test_connection_refused():
    with FakeServer() as server:
        port = server.port
    # Windows retries for about two seconds before giving up
    with pytest.raises((CEConnectionError, CETimeoutError)):
        CEServerClient(port=port, connect_timeout=1).connect()


def test_reads_without_an_open_process():
    with FakeServer([process()]) as server, CEServerClient(port=server.port) as client:
        with pytest.raises(OpenProcessError):
            client.read_int32(BASE)
        with pytest.raises(OpenProcessError):
            client.enumerate_modules()
        with pytest.raises(OpenProcessError):
            client.open_process(99)


def test_oversized_reply_is_rejected():
    with FakeServer([process()]) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        with client._transaction():
            client._sock.sendall(client._build_read(client.handle, BASE, 100, 0))
            with pytest.raises(ProtocolError):
                client._recv_read_response(50)


def test_threads_share_one_client():
    with FakeServer([process()], fragment=500) as server, CEServerClient(port=server.port) as client:
        client.open_process(1234)
        errors = []

        def work(seed):
            try:
                for i in range(40):
                    offset = (seed * 977 + i * 131) % (40 * PAGE)
                    size = 1 + (seed * 37 + i * 997) % 3000
                    assert client.read_bytes(BASE + offset, size, compress=i % 2) == DATA[offset:offset + size]
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert not errors


def test_importing_and_connecting_leaves_logging_alone():
    code = ("import logging, ceserver_api; ceserver_api.CEServerClient(); "
            "assert not logging.getLogger().handlers and logging.getLogger().level == logging.WARNING")
    subprocess.run([sys.executable, "-c", code], check=True)
    assert logging.getLogger("ceserver_api.client").handlers == []
