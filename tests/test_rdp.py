import asyncio
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace

import pytest
from asyauth.common.constants import asyauthSecret


@pytest.fixture(scope="module")
def rdp_class():
    spec = spec_from_file_location("rdp_protocol", Path(__file__).parents[1] / "nxc" / "protocols" / "rdp.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.rdp


class Logger:
    def __init__(self):
        self.messages = []

    def fail(self, message):
        self.messages.append(message)


class Runner:
    def run(self, coroutine):
        raise AssertionError("runner must not be used after the RDP session disconnects")


def test_execute_reports_disconnected_session(rdp_class):
    protocol = SimpleNamespace(
        args=SimpleNamespace(execute="whoami", no_output=False),
        conn=SimpleNamespace(disconnected_evt=SimpleNamespace(is_set=lambda: True)),
        logger=Logger(),
        runner=Runner(),
        username="alice",
    )

    assert rdp_class.execute(protocol) is None
    assert protocol.logger.messages == [
        "RDP session disconnected before command execution; -x/-X was not run"
    ]


def test_screenshot_reports_disconnected_session(rdp_class):
    protocol = SimpleNamespace(
        conn=SimpleNamespace(disconnected_evt=SimpleNamespace(is_set=lambda: True)),
        logger=Logger(),
        runner=Runner(),
        username="alice",
    )

    assert rdp_class.screenshot(protocol) is None
    assert protocol.logger.messages == [
        "RDP session disconnected before screenshot capture; --screenshot was not run"
    ]


def test_plain_rdp_accepts_password_and_rejects_hash(rdp_class):
    calls = []
    protocol = SimpleNamespace(
        login_proto=object(),
        auth=SimpleNamespace(stype=asyauthSecret.PASS),
        args=SimpleNamespace(rdp_timeout=1),
        disconnect=lambda: calls.append("disconnect"),
        create_conn_obj=lambda auth: calls.append("connect"),
        conn=SimpleNamespace(logon_info_received=asyncio.Event()),
        runner=SimpleNamespace(run=asyncio.run),
    )
    protocol.conn.logon_info_received.set()

    assert rdp_class.login_and_confirm(protocol) is True
    assert calls == ["disconnect", "connect"]

    protocol.auth.stype = asyauthSecret.NT
    with pytest.raises(ValueError, match="only a password"):
        rdp_class.login_and_confirm(protocol)
    assert calls == ["disconnect", "connect"]
