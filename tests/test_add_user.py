#!/usr/bin/env python3
# -- coding: utf-8 --
"""Check user names are escaped before they become LDAP distinguished names."""

# Imports
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


NXCModule = import_module("nxc.modules.add-user").NXCModule


@pytest.mark.parametrize(
    ("username", "expected"),
    [("a,b", r"a\,b"), ("a+b", r"a\+b"), ("#admin", r"\#admin")],
)
def test_ldap_add_escapes_cn(username, expected):
    module = NXCModule()
    module.user_name = username
    module.user_password = "fixture-password"
    module.delete = False
    ldap = Mock()
    connection = SimpleNamespace(
        ldap_connection=ldap,
        baseDN="DC=example,DC=test",
        targetDomain="example.test",
    )

    assert module.ldap_user(SimpleNamespace(log=Mock()), connection) == ("example.test", "domain")
    assert ldap.add.call_args.args[0] == f"CN={expected},CN=Users,DC=example,DC=test"
