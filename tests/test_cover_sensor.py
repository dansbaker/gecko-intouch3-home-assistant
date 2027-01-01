"""The spa's cover sensor: reported text becomes an open/closed binary sensor."""

import pytest
from homeassistant.components.binary_sensor import BinarySensorDeviceClass
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.entity_component import DATA_INSTANCES

from custom_components.gecko_intouch3.gecko_iot_client.helpers.telemetry import (
    get_cover_sensor_states,
    is_cover_open,
)

COVER = "binary_sensor.spa_cover_1"


def _shadow(reported):
    return {"state": {"reported": reported}}


@pytest.mark.parametrize(
    ("spa_state", "expected"),
    [
        (_shadow({"sensors_": {"cover": {"1": "CLOSED"}}}), {"1": "CLOSED"}),
        (_shadow({"sensors_": {"cover": {"1": "F_OPEN"}}}), {"1": "F_OPEN"}),
        (
            _shadow({"sensors_": {"cover": {"1": "CLOSED", "2": "F_OPEN"}}}),
            {"1": "CLOSED", "2": "F_OPEN"},
        ),
        ({"reported": {"sensors_": {"cover": {1: "CLOSED"}}}}, {"1": "CLOSED"}),
        (_shadow({"sensors_": {"cover": {"1": None, "2": 3, "3": " "}}}), {}),
        (_shadow({"sensors_": {"cover": "CLOSED"}}), {}),
        (_shadow({"sensors_": []}), {}),
        (_shadow({"zones": {}}), {}),
        ({"state": {"desired": {"sensors_": {"cover": {"1": "CLOSED"}}}}}, {}),
        ({}, {}),
        (None, {}),
    ],
)
def test_cover_states_are_read_only_from_reported_text(spa_state, expected):
    assert get_cover_sensor_states(spa_state) == expected


@pytest.mark.parametrize(
    ("reported", "is_open"),
    [("CLOSED", False), (" closed ", False), ("F_OPEN", True), ("OPEN", True)],
)
def test_only_closed_counts_as_closed(reported, is_open):
    assert is_cover_open(reported) is is_open


async def _report(hass, coord, reported):
    # update_spa_state is what a shadow update calls; it schedules discovery
    # and the listener update itself.
    coord.update_spa_state(_shadow(reported))
    await hass.async_block_till_done()


async def test_cover_entity_appears_when_reported_and_follows_the_cover(
    hass, account, cloud
):
    assert await hass.config_entries.async_setup(account.entry_id)
    await hass.async_block_till_done()
    coord = account.runtime_data.coordinators[0]
    registry = er.async_get(hass)
    try:
        # A spa that reports no cover sensor gets no entity.
        assert hass.states.get(COVER) is None
        await _report(hass, coord, {"zones": {"lighting": {"1": {"active": True}}}})
        assert registry.async_get(COVER) is None

        await _report(hass, coord, {"sensors_": {"cover": {"1": "F_OPEN"}}})
        state = hass.states.get(COVER)
        assert state.state == "on"
        assert state.name == "Spa Cover 1"
        assert state.attributes["reported_state"] == "F_OPEN"
        assert state.attributes["device_class"] == BinarySensorDeviceClass.OPENING
        entity = hass.data[DATA_INSTANCES]["binary_sensor"].get_entity(COVER)
        assert entity.translation_key == "cover"
        item = registry.async_get(COVER)
        assert item.has_entity_name
        assert item.device_id is not None
        assert item.unique_id.endswith("_cover_1")

        await _report(hass, coord, {"sensors_": {"cover": {"1": "CLOSED"}}})
        state = hass.states.get(COVER)
        assert state.state == "off"
        assert state.attributes["reported_state"] == "CLOSED"

        # A report that leaves the cover out keeps the last reported state,
        # and a repeated report does not add a second entity.
        await _report(hass, coord, {"zones": {"lighting": {"1": {"active": False}}}})
        assert hass.states.get(COVER).state == "off"
        await _report(hass, coord, {"sensors_": {"cover": {"1": "F_OPEN"}}})
        assert hass.states.get(COVER).state == "on"
        # A value this integration does not know is shown as open, with its text.
        await _report(hass, coord, {"sensors_": {"cover": {"1": "JAMMED"}}})
        state = hass.states.get(COVER)
        assert state.state == "on"
        assert state.attributes["reported_state"] == "JAMMED"
        covers = [
            item
            for item in er.async_entries_for_config_entry(registry, account.entry_id)
            if "_cover_" in item.unique_id
        ]
        assert len(covers) == 1
    finally:
        assert await hass.config_entries.async_unload(account.entry_id)
