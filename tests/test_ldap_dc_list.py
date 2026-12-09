from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


@pytest.fixture(scope="module")
def ldap_module():
    spec = spec_from_file_location("ldap_dc_list_protocol", Path(__file__).parents[1] / "nxc" / "protocols" / "ldap.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("dns_server", [None, "2001:db8::9"])
def test_dc_list_accepts_ipv6_dns_server(ldap_module, monkeypatch, dns_server):
    real_resolver = ldap_module.resolver.Resolver
    resolvers = []

    def make_resolver(configure):
        result = real_resolver(configure=configure)
        resolvers.append(result)
        return result

    monkeypatch.setattr(ldap_module.resolver, "Resolver", make_resolver)
    monkeypatch.setattr(ldap_module, "parse_result_attributes", lambda response: [])
    client = SimpleNamespace(
        host="2001:db8::1", args=SimpleNamespace(dns_server=dns_server, dns_timeout=1, dns_tcp=False),
        resolver=Mock(return_value={"host": "2001:db8::53"}), search=Mock(return_value=[]), logger=Mock(),
    )

    ldap_module.ldap.dc_list(client)

    assert resolvers[0].nameservers == [dns_server or "2001:db8::53"]
    assert client.resolver.call_count == (0 if dns_server else 1)
    assert client.search.call_count == 2


def test_dc_list_rejects_invalid_dns_server_without_search(ldap_module, monkeypatch):
    monkeypatch.setattr(ldap_module, "parse_result_attributes", lambda response: [])
    client = SimpleNamespace(
        host="2001:db8::1", args=SimpleNamespace(dns_server="not-an-ip", dns_timeout=1, dns_tcp=False),
        resolver=Mock(), search=Mock(), logger=Mock(),
    )

    ldap_module.ldap.dc_list(client)

    client.logger.fail.assert_called_once_with("Could not resolve DNS server not-an-ip")
    client.search.assert_not_called()
