"""Only a V3/both vehicle takes metrics and events from MQTT; the retained purge's
empty messages (retain=0) must not reach a V2 vehicle or a stale cached owner."""

import datetime
from types import SimpleNamespace

import pytest

from app import crud
from app import mqtt_metrics_subscriber as sub_module
from app.database import Base, SessionLocal, engine
from app.models import api as models_api
from app.models import db as models_db
from app.utils import mqtt_topic_auth

UTC = datetime.timezone.utc


@pytest.fixture(scope="module", autouse=True)
def _schema():
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture(autouse=True)
def _clean(db):
    db.query(models_db.Vehicle).delete()
    db.query(models_db.User).delete()
    db.commit()
    mqtt_topic_auth.clear_cache()
    yield
    mqtt_topic_auth.clear_cache()


@pytest.fixture
def seen(monkeypatch):
    """What reached the stores past the gate."""
    calls = {"metrics": [], "charge": [], "events": [], "mqtt_events": []}
    monkeypatch.setattr(sub_module.metrics_manager, "update_metric",
                        lambda *a, **k: calls["metrics"].append(a) or True)
    monkeypatch.setattr(sub_module.charge_manager, "process_metric",
                        lambda *a, **k: calls["charge"].append(a))
    monkeypatch.setattr(sub_module.event_manager, "process_metric",
                        lambda *a, **k: calls["events"].append(a))
    monkeypatch.setattr(sub_module.event_manager, "process_event",
                        lambda *a, **k: calls["mqtt_events"].append(a))
    # update_vehicle's broker side effects are not what is tested here.
    monkeypatch.setattr(crud.vehicle.retained_purge, "retire", lambda *a, **k: None)
    monkeypatch.setattr(crud.vehicle.mqtt_sync_worker, "mark_vehicle_dirty", lambda *a, **k: None)
    return calls


def _days_ago(days):
    return datetime.datetime.now(UTC) - datetime.timedelta(days=days)


def _utc(value):
    # SQLite hands the column back naive.
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _make_vehicle(db, protocol):
    owner = models_db.User(username="owner", email="owner@example.com", hashed_password="x",
                           is_active=True, is_admin=False, is_totp_enabled=False)
    db.add(owner)
    db.commit()
    vehicle = models_db.Vehicle(
        vehicle_id="CAR1", owner_id=owner.id, protocol=protocol,
        encrypted_server_password=b"x",
        last_seen_v3=_days_ago(400), unused_reminder_sent_at=_days_ago(10),
    )
    db.add(vehicle)
    db.commit()
    db.refresh(vehicle)
    return vehicle


def _empty(topic="ovms/owner/CAR1/metric/v/c/charging"):
    # The purge's clear as a live subscriber receives it.
    return SimpleNamespace(topic=topic, payload=b"", retain=False)


def _row(db):
    db.expire_all()
    return crud.vehicle.get_vehicle_by_vehicle_id(db, "CAR1")


def test_the_purge_clear_of_a_v2_vehicle_touches_nothing(db, seen):
    _make_vehicle(db, "v2")

    sub_module.MqttMetricsSubscriber()._on_message(None, None, _empty())

    assert seen["metrics"] == [] and seen["charge"] == [] and seen["events"] == []
    vehicle = _row(db)
    assert vehicle.unused_reminder_sent_at is not None
    assert _utc(vehicle.last_seen_v3) < _days_ago(399)


def test_a_module_event_of_a_v2_vehicle_is_dropped(db, seen, monkeypatch):
    _make_vehicle(db, "v2")
    monkeypatch.setattr(sub_module.event_manager, "wants_event", lambda name: True)

    msg = SimpleNamespace(topic="ovms/owner/CAR1/event/vehicle/charge/12v/start", payload=b"", retain=False)
    sub_module.MqttMetricsSubscriber()._on_message(None, None, msg)

    assert seen["mqtt_events"] == []


@pytest.mark.parametrize("protocol", ["v3", "both"])
def test_the_same_message_of_an_mqtt_vehicle_is_still_processed(db, seen, protocol):
    """Modules publish empty values legitimately; only the protocol gates."""
    _make_vehicle(db, protocol)

    sub_module.MqttMetricsSubscriber()._on_message(None, None, _empty())

    assert seen["charge"] == [("CAR1", "v.c.charging", None, seen["charge"][0][3])]
    assert len(seen["events"]) == 1
    vehicle = _row(db)
    assert vehicle.unused_reminder_sent_at is None
    assert _utc(vehicle.last_seen_v3) > _days_ago(1)


def test_a_switch_to_v2_takes_effect_before_the_purge_publishes(db, seen):
    """A protocol switch to V2 invalidates the cached protocol at once."""
    vehicle = _make_vehicle(db, "v3")
    subscriber = sub_module.MqttMetricsSubscriber()
    subscriber._on_message(None, None, SimpleNamespace(
        topic="ovms/owner/CAR1/metric/v/b/soc", payload=b"80", retain=True))
    assert len(seen["metrics"]) == 1  # cached as V3

    crud.vehicle.update_vehicle(db, vehicle.id, models_api.VehicleUpdate(protocol="v2"))
    seen["charge"].clear()
    subscriber._on_message(None, None, _empty())

    assert seen["charge"] == []
    assert _row(db).unused_reminder_sent_at is not None


def _cached_as_v3(db):
    """A V3 vehicle the subscriber has already seen, so its owner is cached."""
    vehicle = _make_vehicle(db, "v3")
    subscriber = sub_module.MqttMetricsSubscriber()
    subscriber._on_message(None, None, SimpleNamespace(
        topic="ovms/owner/CAR1/metric/v/b/soc", payload=b"80", retain=True))
    return vehicle, subscriber


def test_a_rename_of_the_owner_takes_effect_before_the_purge_publishes(db, seen):
    """An owner rename invalidates the cached owner at once."""
    vehicle, subscriber = _cached_as_v3(db)

    crud.user.update_user(db, vehicle.owner, models_api.UserUpdate(username="renamed"))
    seen["charge"].clear()
    seen["metrics"].clear()
    subscriber._on_message(None, None, _empty())

    assert seen["charge"] == [] and seen["metrics"] == []
    assert _row(db).unused_reminder_sent_at is not None


def test_the_purge_clear_under_a_former_name_raises_no_security_warning(db, seen, caplog):
    """An empty clear under a former name logs no cross-tenant warning; content does."""
    vehicle, subscriber = _cached_as_v3(db)
    crud.user.update_user(db, vehicle.owner, models_api.UserUpdate(username="renamed"))

    with caplog.at_level("DEBUG", logger=mqtt_topic_auth.logger.name):
        subscriber._on_message(None, None, _empty())
    assert not [r for r in caplog.records if r.levelname == "WARNING"]

    caplog.clear()
    with caplog.at_level("DEBUG", logger=mqtt_topic_auth.logger.name):
        subscriber._on_message(None, None, SimpleNamespace(
            topic="ovms/owner/CAR1/metric/v/c/charging", payload=b"yes", retain=False))
    assert [r for r in caplog.records if r.levelname == "WARNING" and "cross-tenant" in r.getMessage()]


def test_an_account_deletion_takes_effect_before_the_purge_publishes(db, seen):
    """Account deletion invalidates the cached owner of its vehicles at once."""
    vehicle, subscriber = _cached_as_v3(db)
    owner_id = vehicle.owner_id

    assert crud.user.delete_user(db, owner_id) is not None
    for calls in seen.values():
        calls.clear()
    subscriber._on_message(None, None, _empty())

    assert seen["charge"] == [] and seen["metrics"] == [] and seen["events"] == []
