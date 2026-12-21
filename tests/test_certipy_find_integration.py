#!/usr/bin/env python3
# -- coding: utf-8 --
"""Exercise the NetExec Certipy module against the pinned Certipy API."""

# Imports
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import Mock


def test_certipy_find_uses_pinned_fork_api_without_a_target(monkeypatch):
    integration = import_module("nxc.modules.certipy-find")
    finder = integration.Find
    output = {"templates": [], "cas": []}
    rendered = []

    monkeypatch.setattr(finder, "get_certificate_templates", lambda self: [])
    monkeypatch.setattr(finder, "get_certificate_authorities", lambda self: [])
    monkeypatch.setattr(finder, "get_issuance_policies", lambda self: [])
    monkeypatch.setattr(finder, "_link_cas_and_templates", lambda self, *_: None)
    monkeypatch.setattr(finder, "_link_templates_and_policies", lambda self, *_: None)
    monkeypatch.setattr(finder, "_process_ca_properties", lambda self, *_: None)
    monkeypatch.setattr(finder, "_process_template_properties", lambda self, *_: None)
    monkeypatch.setattr(finder, "get_output_for_text_and_json", lambda self, *_: output)
    monkeypatch.setattr(integration, "pretty_print", lambda value, **_: rendered.append(value))

    context = SimpleNamespace(log=SimpleNamespace(highlight=Mock()))
    connection = SimpleNamespace(
        args=SimpleNamespace(dns_server=None),
        host="192.0.2.10", hostname="dc", domain="example.test",
        username="fixture", password="fixture", remoteName="dc",
        lmhash="", nthash="", kerberos=False, aesKey=None, kdcHost=None,
        port=389, signing_required=False, cbt_status="Never",
    )
    module = integration.NXCModule()
    module.options(context, {})

    module.on_login(context, connection)

    assert rendered == [output]
