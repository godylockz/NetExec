from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from paramiko.ssh_exception import IncompatiblePeer, SSHException

from nxc.loaders.protocolloader import ProtocolLoader


@pytest.fixture
def ssh_connection():
    loader = ProtocolLoader()
    protocol = loader.load_protocol(loader.get_protocols()["ssh"]["path"]).ssh
    client = object.__new__(protocol)
    client.host = "ssh.invalid"
    client.port = 22
    client.args = SimpleNamespace(key_file=None, ssh_timeout=1)
    client.conn = Mock()
    client.logger = Mock()
    return client


@pytest.mark.parametrize("reason", ["no acceptable kex algorithm", "no acceptable host key"])
def test_incompatible_peer_reports_failure(ssh_connection, reason):
    message = f"Incompatible ssh peer ({reason})"
    ssh_connection.conn.connect.side_effect = IncompatiblePeer(message)

    assert ssh_connection.plaintext_login("fixture-user", "fixture-secret") is False
    ssh_connection.logger.fail.assert_called_once_with(message)
    ssh_connection.logger.exception.assert_not_called()


def test_unexpected_ssh_exception_keeps_traceback(ssh_connection):
    error = SSHException("unexpected failure")
    ssh_connection.conn.connect.side_effect = error

    assert ssh_connection.plaintext_login("fixture-user", "fixture-secret") is False
    ssh_connection.logger.exception.assert_called_once_with(error)
