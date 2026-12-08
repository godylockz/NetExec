from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


@pytest.fixture(scope="module")
def ldap_module():
    spec = spec_from_file_location("ldap_protocol", Path(__file__).parents[1] / "nxc" / "protocols" / "ldap.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ldaps_cbt_probe_changes_token_when_bytes_three_and_fifteen_match(ldap_module, monkeypatch):
    original = bytearray(16)
    original[3] = 42
    original[15] = 43
    connections = []

    class FakeConnection:
        def __init__(self, **kwargs):
            self.channel_binding_value = bytes(original)
            connections.append(self)

        def login(self, **kwargs):
            if self.channel_binding_value is None:
                raise ldap_module.ldap_impacket.LDAPSessionError(errorString="data 52e")
            if self.channel_binding_value != bytes(original):
                raise ldap_module.ldap_impacket.LDAPSessionError(errorString="data 80090346")
            raise ldap_module.ldap_impacket.LDAPSessionError(errorString="data 52e")

    monkeypatch.setattr(ldap_module.ldap_impacket, "LDAPConnection", FakeConnection)
    client = SimpleNamespace(target="fixture.invalid", host="fixture.invalid", baseDN="dc=fixture,dc=invalid", domain="fixture", args=SimpleNamespace(ldap_timeout=1), logger=Mock())

    ldap_module.ldap.check_ldaps_cbt(client)

    assert client.cbt_status == "When Supported"
    assert len(connections) == 2
    assert connections[1].channel_binding_value[15] == 44
