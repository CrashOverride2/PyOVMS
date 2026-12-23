"""
Ownership check for inbound MQTT topics.

OVMS topics are `ovms/{owner_username}/{VEHICLE_ID}/...`. Both backend subscribers
used to take the vehicle from the third segment and ignore the second one entirely,
verifying only that the vehicle existed. That is not enough: the Mosquitto ACL only
constrains the *prefix* an account may publish under, and every API key gets an
account with `topic readwrite ovms/{its-owner}/#`. Publishing to
`ovms/<my-username>/<someone-elses-vehicle>/metric/...` is therefore permitted by the
broker, and the server would happily attribute the data to the other user's car —
metrics, GPS position, charge state, historical records and push notifications alike.

Binding the vehicle to the owner named in the topic is what closes that gap. Keep the
check here rather than in each subscriber so both paths cannot drift apart.

The vehicle's protocol is cached beside its owner, see `topic_vehicle_speaks_mqtt()`.
"""

import logging
import threading
import time
from typing import Optional

from sqlalchemy.orm import Session

from app import crud
from app.utils.db_errors import is_db_unavailable, log_db_unavailable

logger = logging.getLogger(__name__)

# Ownership rarely changes, but it must not be cached forever: a vehicle reassigned by
# an admin has to start working for its new owner without a restart. Negative results
# are cached too, otherwise every message naming an unknown vehicle costs a DB query.
_CACHE_TTL_SECONDS = 300
_CACHE_MAX_ENTRIES = 10_000
_RETRY_AFTER_OUTAGE_SECONDS = 10

MQTT_PROTOCOLS = ('v3', 'both')

# vehicle_id -> (owner_username or None, protocol or None, monotonic timestamp)
_owner_cache: dict[str, tuple[Optional[str], Optional[str], float]] = {}
_lock = threading.Lock()
# Bumped by every invalidation; a lookup that started before one stores nothing.
_generation = 0


def clear_cache() -> None:
    """Drop the memoised ownership map (used by tests and on vehicle CRUD changes)."""
    global _generation
    with _lock:
        _generation += 1
        _owner_cache.clear()


def forget(*vehicle_ids: Optional[str]) -> None:
    """Drop the cached entries of these vehicles; crud calls it after every commit changing one."""
    global _generation
    with _lock:
        _generation += 1
        for vehicle_id in vehicle_ids:
            if vehicle_id:
                _owner_cache.pop(vehicle_id.upper(), None)


def _resolve(db_factory, vehicle_id: str) -> tuple[Optional[str], Optional[str]]:
    """(owner username, protocol) of `vehicle_id`; (None, None) if unknown."""
    now = time.monotonic()
    with _lock:
        cached = _owner_cache.get(vehicle_id)
        generation = _generation
    if cached is not None and now - cached[2] < _CACHE_TTL_SECONDS:
        return cached[0], cached[1]

    db: Session = db_factory()
    try:
        vehicle_db = crud.vehicle.get_vehicle_by_vehicle_id(db, vehicle_id)
        owner = vehicle_db.owner.username if vehicle_db and vehicle_db.owner else None
        protocol = vehicle_db.protocol if vehicle_db else None
    except Exception as e:
        # An outage must not turn a known vehicle into an unknown one: the expired entry
        # stands in for a while (every change removes it, see `forget`).
        if cached is None or not is_db_unavailable(e):
            raise
        log_db_unavailable(logger, "vehicle owner lookup", e)
        with _lock:
            if generation == _generation:
                _owner_cache[vehicle_id] = (cached[0], cached[1],
                                            now - _CACHE_TTL_SECONDS + _RETRY_AFTER_OUTAGE_SECONDS)
        return cached[0], cached[1]
    finally:
        db.close()

    with _lock:
        if generation == _generation:
            # Bound the cache: vehicle IDs come straight off the wire, so an attacker
            # naming random IDs must not be able to grow this dict without limit.
            if len(_owner_cache) >= _CACHE_MAX_ENTRIES:
                _owner_cache.clear()
            _owner_cache[vehicle_id] = (owner, protocol, now)
    return owner, protocol


def resolve_owner(db_factory, vehicle_id: str) -> Optional[str]:
    """Return the owning username for `vehicle_id`, or None if unknown/ownerless."""
    return _resolve(db_factory, vehicle_id)[0]


def topic_owner_matches(db_factory, topic_username: str, vehicle_id: str, quiet: bool = False) -> bool:
    """
    True if `vehicle_id` exists and is owned by `topic_username`.

    Comparison is case-sensitive on the username because usernames are stored and
    validated verbatim (`^[a-zA-Z0-9_-]+$`); the vehicle id is expected upper-cased by
    the caller, matching how it is persisted.

    `quiet` logs a mismatch at DEBUG (the retained purge's clears).
    """
    owner = resolve_owner(db_factory, vehicle_id)
    if owner is None:
        logger.debug("MQTT: dropping message for unknown or ownerless vehicle '%s'", vehicle_id)
        return False
    if owner != topic_username:
        (logger.debug if quiet else logger.warning)(
            "MQTT: rejected cross-tenant publish — topic claims owner '%s' but vehicle "
            "'%s' belongs to '%s'. Dropping.",
            topic_username, vehicle_id, owner,
        )
        return False
    return True


def topic_vehicle_speaks_mqtt(db_factory, topic_username: str, vehicle_id: str, quiet: bool = False) -> bool:
    """`topic_owner_matches()`, and the vehicle's protocol is 'v3' or 'both'.
    A V2-only vehicle has no MQTT login, so nothing under its topics is its own."""
    if not topic_owner_matches(db_factory, topic_username, vehicle_id, quiet=quiet):
        return False
    protocol = _resolve(db_factory, vehicle_id)[1]
    if protocol not in MQTT_PROTOCOLS:
        logger.debug("MQTT: dropping message for vehicle '%s' with protocol %r", vehicle_id, protocol)
        return False
    return True
