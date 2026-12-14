"""Import-time AWS upgrade failures must reach actionable setup recovery."""

import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from homeassistant.config_entries import ConfigEntryState
from homeassistant.helpers import issue_registry as ir

from custom_components.gecko_intouch3 import connection_manager
from custom_components.gecko_intouch3.aws_compat import AwsCrtCompatibilityError
from .conftest import FakeTransporter


def test_component_import_survives_broken_mqtt_runtime():
    """Use a fresh interpreter: cached modules otherwise hide eager imports."""
    code = """
import builtins
original = builtins.__import__
blocked = []
def broken(name, globals=None, locals=None, fromlist=(), level=0):
    if name == 'awscrt' and 'mqtt5' in (fromlist or ()):
        blocked.append(name)
        raise ImportError("cannot import name 'ExponentialBackoffJitterMode' from 'awscrt.io'")
    return original(name, globals, locals, fromlist, level)
builtins.__import__ = broken
from custom_components.gecko_intouch3 import connection_manager as manager
from custom_components.gecko_intouch3.aws_compat import AwsCrtCompatibilityError
assert not blocked, 'MQTT must not be imported while loading the integration'
try:
    manager._create_mqtt_transporter(broker_url='wss://localhost', monitor_id='synthetic')
except AwsCrtCompatibilityError as err:
    assert 'another full Home Assistant restart' in str(err)
    assert isinstance(err.__cause__, ImportError)
else:
    raise AssertionError('broken MQTT runtime must refuse setup')
assert blocked
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).parents[1],
        env={**os.environ},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr


async def test_aws_failure_creates_repair_and_success_clears_it(hass, account, cloud):
    """A failed setup preserves the account and points to a full restart."""
    with patch.object(
        connection_manager,
        "_create_mqtt_transporter",
        side_effect=AwsCrtCompatibilityError(
            "Perform another full Home Assistant restart"
        ),
    ):
        assert not await hass.config_entries.async_setup(account.entry_id)
        await hass.async_block_till_done()
    assert account.state == ConfigEntryState.SETUP_RETRY
    issue = ir.async_get(hass).async_get_issue("gecko_intouch3", "aws_runtime_restart")
    assert issue is not None
    assert issue.translation_key == "aws_runtime_restart"
    assert not issue.is_fixable
    assert account.data["token"]["refresh_token"] == "refresh"
    with patch.object(connection_manager, "_create_mqtt_transporter", FakeTransporter):
        assert await hass.config_entries.async_reload(account.entry_id)
        await hass.async_block_till_done()
    assert account.state == ConfigEntryState.LOADED
    assert (
        ir.async_get(hass).async_get_issue("gecko_intouch3", "aws_runtime_restart")
        is None
    )


def test_guarded_factory_accepts_matched_runtime():
    """The deferred factory still constructs the real transporter normally."""
    transporter = connection_manager._create_mqtt_transporter(
        broker_url="wss://localhost", monitor_id="synthetic"
    )
    assert transporter is not None


def test_guarded_factory_translates_import_error():
    """Report a safe restart instruction instead of a raw import exception."""
    import builtins
    import pytest

    original = builtins.__import__

    def broken(name, globals=None, locals=None, fromlist=(), level=0):
        if name.endswith("transporters.mqtt"):
            raise ImportError("synthetic incompatible runtime")
        return original(name, globals, locals, fromlist, level)

    with patch.object(builtins, "__import__", broken):
        with pytest.raises(
            AwsCrtCompatibilityError, match="another full Home Assistant restart"
        ):
            connection_manager._create_mqtt_transporter(
                broker_url="wss://localhost", monitor_id="synthetic"
            )
