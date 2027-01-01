"""Binary sensor entities for Gecko spa integration."""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
    BinarySensorEntityDescription,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity
from homeassistant.util import slugify

from . import GeckoConfigEntry
from .connection_manager import GECKO_CONNECTION_MANAGER_KEY
from .const import DOMAIN
from .coordinator import GeckoVesselCoordinator
from .entity import GeckoEntityAvailabilityMixin, GeckoZoneEntityMixin
from .gecko_iot_client.helpers.telemetry import (
    get_cover_sensor_states,
    get_flow_initiators,
    get_flow_manual_demand_reason,
    get_flow_runtime_state,
    is_checkflow_active,
    is_cover_open,
    is_filtration_flow_active,
    is_manual_flow_demand,
)
from .gecko_iot_client.models.flow_zone import FlowZone
from .gecko_iot_client.models.temperature_control_zone import TemperatureControlZone
from .gecko_iot_client.models.zone_types import ZoneType

# Explicit platform concurrency: read-only coordinator push updates.
PARALLEL_UPDATES = 0

_LOGGER = logging.getLogger(__name__)


def _vessel_object_id(coordinator: GeckoVesselCoordinator) -> str:
    """Return the vessel part of a suggested entity ID.

    slugify trims and collapses whitespace and punctuation, so a vessel named
    "Downstairs " no longer yields an invalid ID like "downstairs__heating".
    """
    name = (coordinator.vessel_name or "").strip()
    return slugify(name) if name else slugify(str(coordinator.vessel_id))


BINARY_SENSOR_DESCRIPTIONS: tuple[BinarySensorEntityDescription, ...] = (
    BinarySensorEntityDescription(
        key="gateway_status",
        translation_key="gateway_status",
        entity_category=EntityCategory.DIAGNOSTIC,
        device_class=BinarySensorDeviceClass.CONNECTIVITY,
    ),
    BinarySensorEntityDescription(
        key="vessel_status",
        translation_key="vessel_status",
        entity_category=EntityCategory.DIAGNOSTIC,
        device_class=BinarySensorDeviceClass.CONNECTIVITY,
    ),
    BinarySensorEntityDescription(
        key="transport_connection",
        translation_key="transport_connection",
        entity_category=EntityCategory.DIAGNOSTIC,
        device_class=BinarySensorDeviceClass.CONNECTIVITY,
    ),
    BinarySensorEntityDescription(
        key="overall_connection",
        translation_key="overall_connection",
        entity_category=EntityCategory.DIAGNOSTIC,
        device_class=BinarySensorDeviceClass.CONNECTIVITY,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    config_entry: GeckoConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Gecko binary sensor entities from a config entry."""

    runtime = getattr(config_entry, "runtime_data", None)
    coordinators = runtime.coordinators if runtime else []
    if not coordinators:
        _LOGGER.warning("No vessel coordinators found")
        return

    added_eco_zone_ids: dict[str, set[str]] = {}
    added_heating_zone_ids: dict[str, set[str]] = {}
    added_cover_sensor_ids: dict[str, set[str]] = {}

    @callback
    def discover_new_binary_sensor_entities(
        coordinator: GeckoVesselCoordinator,
    ) -> None:
        """Discover binary sensors that depend on reported zones or sensors."""
        vessel_key = f"{coordinator.entry_id}_{coordinator.vessel_id}"
        added_eco_zone_ids.setdefault(vessel_key, set())
        added_heating_zone_ids.setdefault(vessel_key, set())
        added_cover_sensor_ids.setdefault(vessel_key, set())

        new_entities: list[BinarySensorEntity] = []
        # A cover sensor is only known once the spa reports it, which can be
        # after setup; spas without one never get the entity.
        for sensor_id in get_cover_sensor_states(coordinator.get_spa_state()):
            if sensor_id not in added_cover_sensor_ids[vessel_key]:
                new_entities.append(GeckoCoverBinarySensor(coordinator, sensor_id))
                added_cover_sensor_ids[vessel_key].add(sensor_id)
        for zone in coordinator.get_zones_by_type(ZoneType.TEMPERATURE_CONTROL_ZONE):
            zone_id = str(zone.id)
            if not isinstance(zone, TemperatureControlZone):
                continue

            if zone_id not in added_eco_zone_ids[vessel_key]:
                new_entities.append(GeckoEcoModeBinarySensor(coordinator, zone))
                added_eco_zone_ids[vessel_key].add(zone_id)

            if zone_id not in added_heating_zone_ids[vessel_key]:
                new_entities.append(
                    GeckoTemperatureHeatingBinarySensor(coordinator, zone)
                )
                added_heating_zone_ids[vessel_key].add(zone_id)

        if new_entities:
            async_add_entities(new_entities)

    # Create binary sensor entities for each vessel
    entities = []
    for coordinator in coordinators:
        for description in BINARY_SENSOR_DESCRIPTIONS:
            entity = GeckoBinarySensorEntity(
                coordinator=coordinator,
                config_entry=config_entry,
                description=description,
            )
            entities.append(entity)
            _LOGGER.debug(
                "Created binary sensor entity %s for %s",
                description.key,
                coordinator.vessel_name,
            )
        entities.append(
            GeckoSpaInUseBinarySensor(
                coordinator=coordinator,
                config_entry=config_entry,
            )
        )
        entities.append(
            GeckoVesselHeatingBinarySensor(
                coordinator=coordinator,
                config_entry=config_entry,
            )
        )
        entities.append(
            GeckoFiltrationBinarySensor(
                coordinator=coordinator,
                config_entry=config_entry,
            )
        )
        entities.append(
            GeckoFlowCheckBinarySensor(
                coordinator=coordinator,
                config_entry=config_entry,
            )
        )
        discover_new_binary_sensor_entities(coordinator)
        coordinator.register_zone_update_callback(
            lambda coord=coordinator: discover_new_binary_sensor_entities(coord)
        )

    if entities:
        _LOGGER.debug("Adding %d binary sensor entities", len(entities))
        async_add_entities(entities)
    else:
        _LOGGER.debug("No binary sensor entities created")


class GeckoBinarySensorEntity(
    CoordinatorEntity[GeckoVesselCoordinator], BinarySensorEntity
):
    """Representation of a Gecko binary sensor."""

    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: GeckoVesselCoordinator,
        config_entry: GeckoConfigEntry,
        description: BinarySensorEntityDescription,
    ) -> None:
        """Initialize the binary sensor."""
        super().__init__(coordinator)

        self.entity_description = description
        self._attr_is_on = None
        self._monitor_id = coordinator.monitor_id
        self._vessel_name = coordinator.vessel_name
        self._vessel_id = coordinator.vessel_id

        # Set up entity attributes — has_entity_name=True means HA prepends device name
        self._attr_unique_id = (
            f"{config_entry.entry_id}_{coordinator.vessel_id}_{description.key}"
        )

        # Device info for grouping entities
        self._attr_device_info = dr.DeviceInfo(
            identifiers={(DOMAIN, str(coordinator.vessel_id))},
        )

    async def async_added_to_hass(self) -> None:
        """Called when entity is added to hass."""
        await super().async_added_to_hass()

        # Update state immediately when added to hass
        self._update_state()
        _LOGGER.debug(
            "Binary sensor %s added to hass with initial state: %s",
            self.entity_description.key,
            self._attr_is_on,
        )

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        self._update_state()
        self.async_write_ha_state()

    def _update_state(self) -> None:
        """Update the binary sensor state from spa data."""
        # Access connectivity status through connection manager
        try:
            connection_manager = self.hass.data.get(GECKO_CONNECTION_MANAGER_KEY)

            connectivity_status = None
            if connection_manager:
                connection = connection_manager.get_connection(self._monitor_id)
                if connection:
                    # Get connectivity status from connection (updated by gecko client callbacks)
                    connectivity_status = connection.connectivity_status

                    # Fallback to gecko client if connection status not yet updated
                    if not connectivity_status and connection.gecko_client:
                        connectivity_status = (
                            connection.gecko_client.connectivity_status
                        )

            if not connectivity_status:
                self._attr_is_on = None
                return

            # Update connectivity binary sensor state
            self._update_connectivity_from_status(connectivity_status)

        except (AttributeError, TypeError, ValueError) as e:
            _LOGGER.debug(
                "Error updating connectivity binary sensor state for %s: %s",
                self.entity_description.key,
                e,
            )
            self._attr_is_on = None

    def _update_connectivity_from_status(self, connectivity_status) -> None:
        """Update connectivity binary sensor state from connectivity status object."""
        try:
            if self.entity_description.key == "gateway_status":
                # Gateway status is "connected" when connected
                status = str(connectivity_status.gateway_status).lower()
                self._attr_is_on = {"connected": True, "disconnected": False}.get(
                    status
                )

            elif self.entity_description.key == "vessel_status":
                # Vessel status is "running" when running
                status = str(connectivity_status.vessel_status).lower()
                self._attr_is_on = {
                    "running": True,
                    "ready": True,
                    "offline": False,
                    "disconnected": False,
                }.get(status)

            elif self.entity_description.key == "transport_connection":
                # Transport connection is a boolean
                self._attr_is_on = bool(connectivity_status.transport_connected)

            elif self.entity_description.key == "overall_connection":
                # Overall connection is fully connected or not
                self._attr_is_on = bool(connectivity_status.is_fully_connected)

        except (AttributeError, TypeError, ValueError) as e:
            _LOGGER.warning(
                "Error updating connectivity binary sensor %s: %s",
                self.entity_description.key,
                e,
            )
            self._attr_is_on = None


class GeckoSpaInUseBinarySensor(
    GeckoEntityAvailabilityMixin,
    CoordinatorEntity[GeckoVesselCoordinator],
    BinarySensorEntity,
):
    """Binary sensor for derived spa-in-use state."""

    _attr_has_entity_name = True
    _attr_translation_key = "spa_in_use"

    def __init__(
        self,
        coordinator: GeckoVesselCoordinator,
        config_entry: ConfigEntry,
    ) -> None:
        """Initialize the spa-in-use binary sensor."""
        super().__init__(coordinator)
        vessel_id_name = _vessel_object_id(coordinator)

        self._attr_unique_id = (
            f"{config_entry.entry_id}_{coordinator.vessel_id}_spa_in_use"
        )
        self.entity_id = f"binary_sensor.{vessel_id_name}_spa_in_use"
        self._attr_device_info = dr.DeviceInfo(
            identifiers={(DOMAIN, str(coordinator.vessel_id))},
        )
        self._attr_available = False
        self._active_light_zone_ids: list[str] = []
        self._manual_flow_zone_ids: list[str] = []
        self._active_flow_zone_ids: list[str] = []
        self._flow_initiators_by_zone_id: dict[str, list[str]] = {}
        self._flow_manual_reason_by_zone_id: dict[str, str] = {}
        self._raw_flow_state_by_zone_id: dict[str, dict[str, Any]] = {}
        self._update_state()

    def _update_state(self) -> None:
        """Update the derived spa-in-use state."""
        light_zones = self.coordinator.get_zones_by_type(ZoneType.LIGHTING_ZONE)
        flow_zones = self.coordinator.get_zones_by_type(ZoneType.FLOW_ZONE)
        temperature_zones = self.coordinator.get_zones_by_type(
            ZoneType.TEMPERATURE_CONTROL_ZONE
        )
        spa_state = self.coordinator.get_spa_state()

        self._active_light_zone_ids = [
            str(zone.id) for zone in light_zones if getattr(zone, "active", False)
        ]
        self._active_flow_zone_ids = [
            str(zone.id) for zone in flow_zones if getattr(zone, "active", False)
        ]
        self._flow_initiators_by_zone_id = {
            str(zone.id): sorted(get_flow_initiators(zone, spa_state))
            for zone in flow_zones
            if isinstance(zone, FlowZone)
        }
        self._flow_manual_reason_by_zone_id = {
            str(zone.id): get_flow_manual_demand_reason(
                zone,
                spa_state,
                temperature_zones,
            )
            for zone in flow_zones
            if isinstance(zone, FlowZone)
        }
        self._raw_flow_state_by_zone_id = {
            str(zone.id): get_flow_runtime_state(zone, spa_state)
            for zone in flow_zones
            if isinstance(zone, FlowZone)
        }
        self._manual_flow_zone_ids = [
            str(zone.id)
            for zone in flow_zones
            if isinstance(zone, FlowZone)
            and is_manual_flow_demand(zone, spa_state, temperature_zones)
        ]

        self._attr_is_on = bool(
            self._active_light_zone_ids or self._manual_flow_zone_ids
        )

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return the zones that caused the spa to be marked in use."""
        return {
            "active_light_zone_ids": self._active_light_zone_ids,
            "manual_flow_zone_ids": self._manual_flow_zone_ids,
            "active_flow_zone_ids": self._active_flow_zone_ids,
            "flow_initiators_by_zone_id": self._flow_initiators_by_zone_id,
            "flow_manual_reason_by_zone_id": self._flow_manual_reason_by_zone_id,
            "raw_flow_state_by_zone_id": self._raw_flow_state_by_zone_id,
        }

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        self._update_state()
        self.async_write_ha_state()


class GeckoCoverBinarySensor(
    GeckoEntityAvailabilityMixin,
    CoordinatorEntity[GeckoVesselCoordinator],
    BinarySensorEntity,
):
    """Binary sensor for a spa cover sensor: on means the cover is open."""

    _attr_has_entity_name = True
    _attr_translation_key = "cover"
    _attr_device_class = BinarySensorDeviceClass.OPENING

    def __init__(
        self,
        coordinator: GeckoVesselCoordinator,
        sensor_id: str,
    ) -> None:
        """Initialize the cover binary sensor."""
        super().__init__(coordinator)
        self._sensor_id = sensor_id
        vessel_id_name = _vessel_object_id(coordinator)
        self._attr_translation_placeholders = {"sensor_id": sensor_id}
        self._attr_unique_id = (
            f"{coordinator.entry_id}_{coordinator.vessel_id}_cover_{sensor_id}"
        )
        self.entity_id = f"binary_sensor.{vessel_id_name}_cover_{slugify(sensor_id)}"
        self._attr_device_info = dr.DeviceInfo(
            identifiers={(DOMAIN, str(coordinator.vessel_id))},
        )
        self._attr_available = False
        self._reported_state: str | None = None
        self._update_state()

    def _update_state(self) -> None:
        """Read the reported cover text; a report without it keeps the last one."""
        reported = get_cover_sensor_states(self.coordinator.get_spa_state()).get(
            self._sensor_id
        )
        if reported is None:
            return
        self._reported_state = reported
        self._attr_is_on = is_cover_open(reported)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Expose the spa's own text so unrecognized values stay visible."""
        return {"reported_state": self._reported_state}

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        self._update_state()
        self.async_write_ha_state()


class GeckoEcoModeBinarySensor(
    GeckoZoneEntityMixin,
    GeckoEntityAvailabilityMixin,
    CoordinatorEntity[GeckoVesselCoordinator],
    BinarySensorEntity,
):
    """Binary sensor for Gecko temperature eco mode."""

    _zone_type = ZoneType.TEMPERATURE_CONTROL_ZONE
    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: GeckoVesselCoordinator,
        zone: TemperatureControlZone,
    ) -> None:
        """Initialize the eco mode binary sensor."""
        super().__init__(coordinator)
        self._zone = zone
        vessel_id_name = _vessel_object_id(coordinator)
        self._attr_translation_key = "eco_mode"
        self._attr_translation_placeholders = {"zone_name": zone.name}
        self._attr_unique_id = (
            f"{coordinator.entry_id}_{coordinator.vessel_id}_eco_mode_{zone.id}"
        )
        self.entity_id = f"binary_sensor.{vessel_id_name}_eco_mode_{zone.id}"
        self._attr_device_info = dr.DeviceInfo(
            identifiers={(DOMAIN, str(coordinator.vessel_id))},
        )
        self._attr_available = False
        self._update_state()

    def _update_state(self) -> None:
        """Update the eco mode state from the temperature zone."""
        if self._current_zone() is None:
            return
        mode = getattr(self._zone, "mode", None)
        self._attr_is_on = bool(mode and mode.eco)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return related temperature details."""
        if self._current_zone() is None:
            return {}
        return {
            "status": self._zone.status.name if self._zone.status else None,
            "current_temperature": self._zone.temperature,
            "target_temperature": self._zone.target_temperature,
        }

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        self._update_state()
        self.async_write_ha_state()


class GeckoTemperatureHeatingBinarySensor(
    GeckoZoneEntityMixin,
    GeckoEntityAvailabilityMixin,
    CoordinatorEntity[GeckoVesselCoordinator],
    BinarySensorEntity,
):
    """Binary sensor for Gecko temperature heating state."""

    _zone_type = ZoneType.TEMPERATURE_CONTROL_ZONE
    _attr_has_entity_name = True

    _attr_device_class = BinarySensorDeviceClass.HEAT

    def __init__(
        self,
        coordinator: GeckoVesselCoordinator,
        zone: TemperatureControlZone,
    ) -> None:
        """Initialize the per-zone heating binary sensor."""
        super().__init__(coordinator)
        self._zone = zone
        vessel_id_name = _vessel_object_id(coordinator)
        self._attr_translation_key = "zone_heating"
        self._attr_translation_placeholders = {"zone_name": zone.name}
        self._attr_unique_id = (
            f"{coordinator.entry_id}_{coordinator.vessel_id}_heating_{zone.id}"
        )
        self.entity_id = f"binary_sensor.{vessel_id_name}_heating_{zone.id}"
        self._attr_device_info = dr.DeviceInfo(
            identifiers={(DOMAIN, str(coordinator.vessel_id))},
        )
        self._attr_available = False
        self._update_state()

    def _update_state(self) -> None:
        """Update per-zone heating state from the temperature zone."""
        if self._current_zone() is None:
            return
        status = getattr(self._zone, "status", None)
        self._attr_is_on = bool(status and status.is_heating)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return related temperature details."""
        if self._current_zone() is None:
            return {}
        return {
            "status": self._zone.status.name if self._zone.status else None,
            "current_temperature": self._zone.temperature,
            "target_temperature": self._zone.target_temperature,
        }

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        self._update_state()
        self.async_write_ha_state()


class GeckoVesselHeatingBinarySensor(
    GeckoEntityAvailabilityMixin,
    CoordinatorEntity[GeckoVesselCoordinator],
    BinarySensorEntity,
):
    """Binary sensor for vessel-level aggregate heating state."""

    _attr_device_class = BinarySensorDeviceClass.HEAT
    _attr_has_entity_name = True
    _attr_translation_key = "heating"

    def __init__(
        self,
        coordinator: GeckoVesselCoordinator,
        config_entry: ConfigEntry,
    ) -> None:
        """Initialize the vessel heating binary sensor."""
        super().__init__(coordinator)
        vessel_id_name = _vessel_object_id(coordinator)

        self._attr_unique_id = (
            f"{config_entry.entry_id}_{coordinator.vessel_id}_heating"
        )
        self.entity_id = f"binary_sensor.{vessel_id_name}_heating"
        self._attr_device_info = dr.DeviceInfo(
            identifiers={(DOMAIN, str(coordinator.vessel_id))},
        )
        self._attr_available = False
        self._heating_zone_ids: list[str] = []
        self._temperature_zone_count = 0
        self._update_state()

    def _update_state(self) -> None:
        """Update vessel-level heating state from all temperature zones."""
        temperature_zones = self.coordinator.get_zones_by_type(
            ZoneType.TEMPERATURE_CONTROL_ZONE
        )
        self._temperature_zone_count = len(temperature_zones)
        self._heating_zone_ids = [
            str(zone.id)
            for zone in temperature_zones
            if isinstance(zone, TemperatureControlZone)
            and getattr(zone, "status", None)
            and zone.status.is_heating
        ]
        self._attr_is_on = bool(self._heating_zone_ids)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return aggregate heating details."""
        return {
            "heating_zone_ids": self._heating_zone_ids,
            "heating_zone_count": len(self._heating_zone_ids),
            "temperature_zone_count": self._temperature_zone_count,
        }

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        self._update_state()
        self.async_write_ha_state()


class GeckoAutomaticFlowBinarySensor(
    GeckoEntityAvailabilityMixin,
    CoordinatorEntity[GeckoVesselCoordinator],
    BinarySensorEntity,
):
    """Base sensor for vessel-level automatic flow initiators."""

    _attr_has_entity_name = True

    _activity_key: str

    def __init__(
        self,
        coordinator: GeckoVesselCoordinator,
        config_entry: ConfigEntry,
    ) -> None:
        """Initialize an automatic flow binary sensor."""
        super().__init__(coordinator)
        vessel_id_name = _vessel_object_id(coordinator)
        self._attr_translation_key = self._activity_key
        self._attr_unique_id = (
            f"{config_entry.entry_id}_{coordinator.vessel_id}_{self._activity_key}"
        )
        self.entity_id = f"binary_sensor.{vessel_id_name}_{self._activity_key}"
        self._attr_device_info = dr.DeviceInfo(
            identifiers={(DOMAIN, str(coordinator.vessel_id))},
        )
        self._attr_available = False
        self._filtration_zone_ids: list[str] = []
        self._checkflow_zone_ids: list[str] = []
        self._active_flow_zone_ids: list[str] = []
        self._flow_initiators_by_zone_id: dict[str, list[str]] = {}
        self._update_state()

    def _update_state(self) -> None:
        """Update automatic flow state from flow-zone initiators."""
        spa_state = self.coordinator.get_spa_state()
        flow_zones = [
            zone
            for zone in self.coordinator.get_zones_by_type(ZoneType.FLOW_ZONE)
            if isinstance(zone, FlowZone)
        ]

        self._active_flow_zone_ids = [
            str(zone.id) for zone in flow_zones if getattr(zone, "active", False)
        ]
        self._filtration_zone_ids = [
            str(zone.id)
            for zone in flow_zones
            if is_filtration_flow_active(zone, spa_state)
        ]
        self._checkflow_zone_ids = [
            str(zone.id) for zone in flow_zones if is_checkflow_active(zone, spa_state)
        ]
        self._flow_initiators_by_zone_id = {
            str(zone.id): sorted(get_flow_initiators(zone, spa_state))
            for zone in flow_zones
        }
        active_zone_ids = (
            self._filtration_zone_ids
            if self._activity_key == "filtration"
            else self._checkflow_zone_ids
        )
        self._attr_is_on = bool(active_zone_ids)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return filtration and check-flow details."""
        return {
            "filtration_zone_ids": self._filtration_zone_ids,
            "checkflow_zone_ids": self._checkflow_zone_ids,
            "active_flow_zone_ids": self._active_flow_zone_ids,
            "flow_initiators_by_zone_id": self._flow_initiators_by_zone_id,
        }

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        self._update_state()
        self.async_write_ha_state()


class GeckoFiltrationBinarySensor(GeckoAutomaticFlowBinarySensor):
    """Binary sensor for vessel-level automatic filtration state."""

    _activity_key = "filtration"


class GeckoFlowCheckBinarySensor(GeckoAutomaticFlowBinarySensor):
    """Binary sensor for vessel-level automatic check-flow state."""

    _activity_key = "flow_check"
