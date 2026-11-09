"""Recorded metrics (V3 names, native units) and how a V2 frame maps onto them.

`deadband` is the smallest change worth a row; below it a value counts as unchanged.
"""
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class MetricDefinition:
    deadband: float
    unit: str
    # Group (and order) in the clients' metric picker.
    group: str


METRICS: dict[str, MetricDefinition] = {
    "v.b.soc": MetricDefinition(0.5, "%", "battery"),
    "v.b.range.est": MetricDefinition(1.0, "km", "battery"),
    "v.b.range.ideal": MetricDefinition(1.0, "km", "battery"),
    "v.b.soh": MetricDefinition(0.1, "%", "battery"),
    "v.b.cac": MetricDefinition(0.1, "Ah", "battery"),
    "v.b.voltage": MetricDefinition(0.5, "V", "battery"),
    "v.b.current": MetricDefinition(1.0, "A", "battery"),
    "v.b.power": MetricDefinition(0.5, "kW", "battery"),
    "v.b.temp": MetricDefinition(0.5, "°C", "battery"),
    "v.b.12v.voltage": MetricDefinition(0.05, "V", "aux"),
    "v.b.12v.current": MetricDefinition(0.1, "A", "aux"),
    "v.e.temp": MetricDefinition(0.5, "°C", "climate"),
    "v.e.cabintemp": MetricDefinition(0.5, "°C", "climate"),
    "v.p.odometer": MetricDefinition(1.0, "km", "vehicle"),
}

# Charging is left to the charge log.

# A 0 counts only once the vehicle has reported another value: integrations without
# the sensor send 0 as "no reading".
ZERO_NEEDS_HISTORY = frozenset({"v.b.temp", "v.e.temp", "v.e.cabintemp", "v.b.12v.current"})

# Not recorded; they select the shorter sampling interval.
ACTIVITY_METRICS = ("v.e.on", "v.c.charging")

_KM_PER_MILE = 1.609344


def parse_value(raw) -> Optional[float]:
    """A finite float, or None for anything a chart cannot draw."""
    if raw is None:
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    if value != value or value in (float("inf"), float("-inf")):
        return None
    return value


def parse_flag(raw) -> Optional[bool]:
    if raw is None:
        return None
    text = str(raw).strip().lower()
    if text in ("yes", "true", "1", "on"):
        return True
    if text in ("no", "false", "0", "off"):
        return False
    return None


def _distance_km(value: Optional[float], units: Optional[str]) -> Optional[float]:
    if value is None:
        return None
    if units and units.upper() == "M":
        return value * _KM_PER_MILE
    return value


def _known(value: Optional[float]) -> Optional[float]:
    """A V2 frame carries 0 in a field it has no reading for."""
    if value is None or value == 0:
        return None
    return value


def v2_status_values(msg) -> dict[str, Optional[float]]:
    """The recorded metrics in a V2 `S` frame (StatusMessageData)."""
    units = msg.units
    return {
        "v.b.soc": msg.soc,
        "v.b.range.est": _distance_km(msg.estimated_range, units),
        "v.b.range.ideal": _distance_km(msg.ideal_range, units),
        "v.b.soh": _known(msg.battery_soh_percent),
        "v.b.cac": _known(msg.vehicle_cac100_ah),
        "v.b.voltage": _known(msg.battery_voltage),
        "v.b.current": msg.battery_current,
    }


def v2_environment_values(msg, units: Optional[str]) -> dict[str, Optional[float]]:
    """The recorded metrics in a V2 `D` frame; `units` comes from the last `S` frame."""
    odo10 = _known(msg.odometer_10th_unit)
    return {
        "v.b.temp": msg.temp_battery_c,
        "v.e.temp": msg.temp_ambient_c,
        "v.e.cabintemp": msg.temp_cabin_c,
        "v.b.12v.voltage": _known(msg.vehicle_12v_line_voltage),
        "v.b.12v.current": msg.vehicle_12v_current,
        "v.p.odometer": _distance_km(odo10 / 10.0, units) if odo10 is not None else None,
    }


def v2_activity(msg) -> dict[str, Optional[bool]]:
    return {"v.e.on": msg.car_on, "v.c.charging": msg.charging}
