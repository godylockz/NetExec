import struct
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


@pytest.fixture(scope="module")
def psql_module():
    spec = spec_from_file_location("psql_protocol", Path(__file__).parents[1] / "nxc" / "protocols" / "psql.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeSocket:
    def __init__(self, response):
        self.response = response
        self.bytes_read = 0
        self.closed = False

    def sendall(self, data):
        assert data

    def recv(self, count):
        chunk = self.response[self.bytes_read:self.bytes_read + count]
        self.bytes_read += len(chunk)
        return chunk

    def close(self):
        self.closed = True


def probe(psql_module, monkeypatch, response):
    sock = FakeSocket(response)
    monkeypatch.setattr(psql_module.socket, "create_connection", lambda *args, **kwargs: sock)
    client = SimpleNamespace(host="fixture.invalid", port=5432, args=SimpleNamespace(psql_timeout=1, database="postgres"), logger=Mock(), protocol_version=None)
    result = psql_module.psql.probe_protocol_version(client)
    return result, client, sock


def test_probe_reads_valid_version_reply(psql_module, monkeypatch):
    body = struct.pack("!II", (3 << 16) | 2, 0)
    result, client, sock = probe(psql_module, monkeypatch, b"v" + struct.pack("!I", len(body) + 4) + body)

    assert result is True
    assert client.protocol_version == "3.2"
    assert sock.closed


@pytest.mark.parametrize("length", [0, 3, 65537, 2**32 - 1])
def test_probe_rejects_invalid_length_before_reading_body(psql_module, monkeypatch, length):
    result, client, sock = probe(psql_module, monkeypatch, b"R" + struct.pack("!I", length))

    assert result is False
    assert client.protocol_version is None
    assert sock.bytes_read == 5
    assert sock.closed
