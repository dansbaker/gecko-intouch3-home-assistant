"""Read-only Waterlab reading extraction, adapted from @markus-lassfolk.

Only actual reading values are exposed; calibration settings and cloud dosing
instructions never become measurements or commands.
"""

# SPDX-License-Identifier: Apache-2.0
# Extracted from the community HA integration; see ../NOTICE and ../LICENSE-APACHE.

from __future__ import annotations

import math
from typing import Any


def _number(value):
    return (
        value
        if isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        else None
    )


def extract_readings(payload: Any) -> dict[str, dict]:
    """Extract bounded chemistry records from the v6 vessel response."""
    if not isinstance(payload, dict):
        return {}
    status = payload.get("status")
    status = status if isinstance(status, dict) else {}
    result = {}
    for root in (payload, status):
        for collection in (
            "readings",
            "monitorReadings",
            "reportReadings",
            "computedReadings",
        ):
            records = root.get(collection)
            if not isinstance(records, dict):
                continue
            for key, record in records.items():
                if key not in READING_TYPES or not isinstance(record, dict):
                    continue
                value = _number(record.get("value"))
                if value is None or (key == "ph" and not 0 <= value <= 14):
                    continue
                metadata = {
                    name: item[:255]
                    for name in (
                        "title",
                        "unit",
                        "status",
                        "source",
                        "updatedAt",
                        "lastUpdated",
                        "readingType",
                    )
                    if isinstance((item := record.get(name)), str)
                }
                result[key] = {**metadata, "value": value}
    disc = status.get("discElements", status.get("disc_elements", {}))
    disc = disc if isinstance(disc, dict) else {}
    for key, aliases, leaves in (
        ("ph", ("phStatus", "ph_status"), ("value", "ph", "reading", "current")),
        (
            "orp",
            ("orpStatus", "orp_status"),
            ("value", "orp", "reading", "current", "mv"),
        ),
    ):
        if key in result:
            continue
        for source in (disc, status):
            for alias in aliases:
                record = source.get(alias)
                candidates = (
                    [record.get(leaf) for leaf in leaves]
                    if isinstance(record, dict)
                    else [record]
                )
                value = next(
                    (
                        n
                        for candidate in candidates
                        if (n := _number(candidate)) is not None
                    ),
                    None,
                )
                if value is not None and (key != "ph" or 0 <= value <= 14):
                    result[key] = {
                        "value": value,
                        "source": "Gecko cloud summary",
                        "unit": "pH" if key == "ph" else "mV",
                    }
                    break
            if key in result:
                break
    return result


READING_TYPES = frozenset(
    {
        "ph",
        "orp",
        "waterTemp",
        "alkalinity",
        "chlorine",
        "bromine",
        "hardness",
        "cyanuricAcid",
        "freeChlorine",
        "totalChlorine",
    }
)


def measurement_freshness(record: dict, now=None) -> dict:
    """Report measurement age only for valid timezone-aware cloud timestamps.

    A missing/invalid timestamp is unknown, never replaced by poll time. Future
    timestamps are explicit clock skew, not evidence of a fresh measurement.
    """
    from datetime import datetime, timezone

    now = now or datetime.now(timezone.utc)
    for field in ("updatedAt", "lastUpdated"):
        value = record.get(field)
        if not isinstance(value, str):
            continue
        try:
            measured = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if measured.tzinfo is None:
                continue
            age = (now - measured).total_seconds()
        except (ValueError, OverflowError):
            continue
        return {
            "measurement_timestamp": measured.isoformat(),
            "measurement_age_seconds": max(0, int(age)),
            "measurement_time_status": "future" if age < 0 else "known",
        }
    return {"measurement_time_status": "unknown"}


def reading_diagnostics(readings: dict, now=None) -> list[dict]:
    """Allowlist metadata; free text, values and unknown types stay private."""
    result = []
    allowed = {
        "unit": {
            "pH",
            "ph",
            "mV",
            "V",
            "ppm",
            "mg/L",
            "°C",
            "°F",
            "C",
            "F",
            "celsius",
            "fahrenheit",
        },
        "source": {"monitor", "manual", "computed", "Gecko cloud summary"},
        "status": {"high", "low", "normal", "ok", "warning", "error", "unknown"},
    }
    for kind, record in sorted(readings.items()):
        if kind not in READING_TYPES or not isinstance(record, dict):
            continue
        item = {"type": kind, **measurement_freshness(record, now)}
        for field, choices in allowed.items():
            value = record.get(field)
            if isinstance(value, str):
                item[field] = value if value in choices else "unrecognized"
        result.append(item)
    return result


def candidate_diagnostics(payload: Any) -> list[dict]:
    """Describe competing modeled readings without values or private fields."""
    if not isinstance(payload, dict):
        return []
    status = payload.get("status")
    status = status if isinstance(status, dict) else {}
    result = []
    for root_name, root in (("root", payload), ("status", status)):
        for collection in ("readings", "monitorReadings", "reportReadings", "computedReadings"):
            records = root.get(collection)
            if not isinstance(records, dict):
                continue
            for kind in sorted(READING_TYPES):
                record = records.get(kind)
                if not isinstance(record, dict):
                    continue
                valid = _number(record.get("value")) is not None
                if kind == "ph" and valid:
                    valid = 0 <= record["value"] <= 14
                metadata = reading_diagnostics({kind: record})[0]
                result.append({**metadata, "collection": f"{root_name}.{collection}", "valid_value": valid, "selected": False})
    for kind in READING_TYPES:
        matches = [r for r in result if r["type"] == kind and r["valid_value"]]
        if matches:
            matches[-1]["selected"] = True
    return result
