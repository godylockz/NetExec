from importlib import import_module
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


NXCModule = import_module("nxc.modules.change-password").NXCModule


@pytest.mark.parametrize(
    ("username", "expected_filter"),
    [
        ("alice", "(sAMAccountName=alice)"),
        ("user*)(|(sAMAccountName=*))", r"(sAMAccountName=user\2a\29\28|\28sAMAccountName=\2a\29\29)"),
        ("admin\\bad", r"(sAMAccountName=admin\5cbad)"),
    ],
)
def test_ldap_search_escapes_account_name(username, expected_filter):
    module = NXCModule()
    module.connection = SimpleNamespace(search=Mock(return_value=[]))
    module.context = SimpleNamespace(log=Mock())

    assert module.ldap_find_user_dn(username) is None
    module.connection.search.assert_called_once_with(searchFilter=expected_filter, attributes=["distinguishedName"])


def test_password_and_hash_cannot_both_be_set():
    module = NXCModule()
    context = SimpleNamespace(log=Mock())

    assert module.options(context, {"NEWPASS": "synthetic-password", "NEWNTHASH": "0" * 32}) is False
    context.log.fail.assert_called_once()
