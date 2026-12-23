"""A database that is away for a minute must not cost what a vehicle says only once.
"""
import datetime
import logging
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import db as models_db
from app.services.charge_logger import charge_manager as charge_module
from app.services.charge_logger import models as charge_models
from app.services.charge_logger.charge_manager import ChargeManager
from app.services.event_logger import event_manager as event_module
from app.services.event_logger import models as event_models
from app.services.event_logger.event_manager import EventManager
from app.utils import db_errors, mqtt_topic_auth
from app.utils.timestamps import as_utc, bounded_seconds

T0 = datetime.datetime(2026, 12, 12, 14, 0, tzinfo=datetime.timezone.utc)


def _at(minutes):
    return T0 + datetime.timedelta(minutes=minutes)


def _refused():
    return OperationalError("SELECT 1", {}, Exception("connection refused"))


class _Away:
    """A session on a database that refuses connections."""

    def __getattr__(self, name):
        def fail(*args, **kwargs):
            raise _refused()
        return fail

    def rollback(self):
        pass

    def close(self):
        pass


class _Database:
    def __init__(self, session):
        self.session = session
        self.away = False
        self.metrics = {"v.b.soc": "20", "v.e.on": "no", "v.c.charging": "no"}

    def __call__(self):
        return _Away() if self.away else self.session


@pytest.fixture()
def database(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    owner = models_db.User(username="owner", email="o@example.invalid", hashed_password="x", is_active=True)
    session.add(owner)
    session.commit()
    session.add(models_db.Vehicle(vehicle_id="CAR1", owner_id=owner.id, protocol="v3",
                                  encrypted_server_password=b"x", enable_charge_logging=True))
    session.commit()
    db = _Database(session)
    for module in (charge_module, event_module):
        monkeypatch.setattr(module, "SessionLocal", db)
    monkeypatch.setattr(charge_module.metrics_manager, "get_metrics_for_vehicle", lambda v: dict(db.metrics))
    monkeypatch.setattr(ChargeManager, "DB_RETRY_SECONDS", 0.0)
    monkeypatch.setattr(EventManager, "DB_RETRY_SECONDS", 0.0)
    db_errors._logged_at.clear()
    yield db
    session.close()
    engine.dispose()


@pytest.fixture()
def charges(database):
    manager = ChargeManager()

    def send(name, value, minute, retained=False):
        database.metrics[name] = value
        manager.process_metric("CAR1", name, value, _at(minute), retained=retained)
    manager.send = send
    return manager


def _logs(database):
    database.session.expire_all()
    return database.session.query(charge_models.ChargeLog).order_by(charge_models.ChargeLog.start_time).all()


# --- charge log ---------------------------------------------------------------------

def test_a_charge_started_during_the_outage_is_recorded_from_its_start(database, charges):
    charges.send("v.b.soc", "20", 0)
    database.away = True
    charges.send("v.c.charging", "yes", 1)
    charges.send("v.b.soc", "21", 2)
    database.away = False
    charges.send("v.b.soc", "30", 10)
    log, = _logs(database)
    assert as_utc(log.start_time) == _at(1)
    assert log.start_soc == 20.0
    assert charges.active_sessions["CAR1"].charge_log_id == log.id


def test_a_charge_ended_during_the_outage_ends_when_it_did(database, charges):
    charges.send("v.c.charging", "yes", 0)
    charges.send("v.c.kwh", "10.0", 20)
    database.away = True
    charges.send("v.c.kwh", "12.5", 28)
    charges.send("v.b.soc", "80", 29)
    charges.send("v.c.charging", "no", 30)
    charges.send("v.b.soc", "70", 50)  # driving again
    database.away = False
    charges.send("v.b.soc", "69", 51)
    log, = _logs(database)
    assert as_utc(log.end_time) == _at(30)
    assert log.end_soc == 80.0
    assert log.energy_added_kwh == 12.5
    assert "CAR1" not in charges.active_sessions


def test_two_charges_around_the_outage_do_not_become_one(database, charges):
    charges.send("v.c.charging", "yes", 0)
    charges.send("v.b.soc", "50", 20)
    database.away = True
    charges.send("v.c.charging", "no", 21)
    charges.send("v.c.charging", "yes", 40)
    database.away = False
    # The second start waits out the gap after the first end, which is written now.
    charges.send("v.b.soc", "51", 41)
    charges._last_session_end["CAR1"] -= ChargeManager.MIN_SESSION_GAP_SECONDS
    charges.send("v.b.soc", "52", 42)
    first, second = _logs(database)
    assert as_utc(first.end_time) == _at(21)
    assert as_utc(second.start_time) == _at(40) and second.end_time is None


def test_a_whole_charge_within_the_outage_is_recorded(database, charges):
    charges.send("v.b.soc", "20", 0)
    database.away = True
    charges.send("v.c.charging", "yes", 1)
    charges.send("v.b.soc", "60", 30)
    charges.send("v.c.charging", "no", 31)
    database.away = False
    charges.send("v.b.soc", "60", 32)
    log, = _logs(database)
    assert (as_utc(log.start_time), as_utc(log.end_time)) == (_at(1), _at(31))


def test_a_flapping_metric_during_an_outage_stays_bounded(database, charges):
    charges.send("v.b.soc", "20", 0)
    database.away = True
    for i in range(200):
        charges.send("v.c.charging", "yes" if i % 2 == 0 else "no", 1 + i / 100)
    edges = charges._edges["CAR1"]
    assert len(edges) <= ChargeManager.MAX_PENDING_EDGES
    assert all(a.charging != b.charging for a, b in zip(edges, edges[1:], strict=False))


def test_the_housekeeping_pass_writes_what_waits(database, charges):
    charges.send("v.c.charging", "yes", 0)
    charges.send("v.b.soc", "50", 20)
    database.away = True
    charges.send("v.c.charging", "no", 21)
    database.away = False
    charges.check_for_stale_sessions(database.session)
    assert as_utc(_logs(database)[0].end_time) == _at(21)


# --- charge log: the gap and the switch ----------------------------------------------

def test_a_charge_right_after_a_flicker_is_recorded(database, charges):
    """It was refused for the 30 s gap and the module never says "charging" again."""
    charges.send("v.c.charging", "yes", 0)
    charges.send("v.c.charging", "no", 0.1)
    charges.send("v.c.charging", "yes", 0.3)
    assert _logs(database) == []
    charges._last_session_end["CAR1"] -= ChargeManager.MIN_SESSION_GAP_SECONDS
    charges.send("v.b.soc", "25", 1)
    log, = _logs(database)
    assert as_utc(log.start_time) == _at(0.3)


def test_flips_within_the_gap_open_nothing(database, charges):
    for i in range(20):
        charges.send("v.c.charging", "yes" if i % 2 == 0 else "no", i / 20)
    assert _logs(database) == []


def test_the_logging_switch_takes_effect_without_a_restart(database, charges):
    def switch(on):
        database.session.query(models_db.Vehicle).update({"enable_charge_logging": on})
        database.session.commit()

    charges.send("v.c.charging", "yes", 0)
    charges.send("v.b.soc", "50", 20)
    switch(False)
    charges.invalidate("CAR1")
    charges.send("v.b.soc", "51", 21)
    charges.send("v.b.soc", "60", 40)
    log, = _logs(database)
    # Ended where it was last heard: the message that noticed.
    assert as_utc(log.end_time) == _at(21)

    switch(True)
    charges.invalidate("CAR1")
    charges._last_session_end.clear()
    charges.send("v.c.charging", "yes", 60)
    assert len(_logs(database)) == 2


def test_the_switch_is_re_read_even_when_nobody_says_so(database, charges, monkeypatch):
    charges.send("v.c.charging", "yes", 0)
    database.session.query(models_db.Vehicle).update({"enable_charge_logging": False})
    database.session.commit()
    monkeypatch.setattr(ChargeManager, "ENABLED_CACHE_SECONDS", 0.0)
    charges.send("v.b.soc", "50", 20)
    assert "CAR1" not in charges.active_sessions


def test_a_failure_that_would_repeat_does_not_block_the_queue(database, charges, monkeypatch):
    def broken(*args, **kwargs):
        raise IntegrityError("INSERT", {}, Exception("constraint"))

    with monkeypatch.context() as m:
        m.setattr(charge_module.crud, "create_charge_log", broken)
        with pytest.raises(IntegrityError):
            charges.send("v.c.charging", "yes", 0)
    assert "CAR1" not in charges._edges


# --- vehicle events -------------------------------------------------------------------

def _events(database):
    database.session.expire_all()
    return database.session.query(event_models.VehicleEvent).all()


def test_a_vehicle_event_survives_the_outage(database):
    manager = EventManager()

    def send(name, value, minute):
        database.metrics[name] = value
        manager.process_metric("CAR1", name, value, _at(minute))

    send("v.e.hvac", "no", 0)
    database.away = True
    send("v.e.hvac", "yes", 5)
    database.away = False
    send("v.b.soc", "59", 7)
    event, = _events(database)
    assert as_utc(event.start_time) == _at(5)

    database.away = True
    send("v.e.hvac", "no", 15)
    assert "CAR1" in manager.active
    database.away = False
    send("v.b.soc", "58", 20)
    event, = _events(database)
    assert as_utc(event.end_time) == _at(15)
    assert "CAR1" not in manager.active


# --- the owner lookup, metric history, history records ---------------------------------

def test_a_known_vehicle_stays_known_during_the_outage(database, monkeypatch):
    mqtt_topic_auth.clear_cache()
    assert mqtt_topic_auth.topic_vehicle_speaks_mqtt(database, "owner", "CAR1")
    monkeypatch.setattr(mqtt_topic_auth, "_CACHE_TTL_SECONDS", 0)
    database.away = True
    assert mqtt_topic_auth.topic_vehicle_speaks_mqtt(database, "owner", "CAR1")
    assert not mqtt_topic_auth.topic_vehicle_speaks_mqtt(database, "someone", "CAR1")
    mqtt_topic_auth.forget("CAR1")
    with pytest.raises(OperationalError):
        mqtt_topic_auth.topic_vehicle_speaks_mqtt(database, "owner", "CAR1")
    mqtt_topic_auth.clear_cache()


def test_metric_history_keeps_its_batch_for_the_next_flush(database, monkeypatch):
    from app.services.metric_history import models as history_models
    from app.services.metric_history import recorder as recorder_module

    monkeypatch.setattr(recorder_module.settings, "METRIC_HISTORY_ENABLED", True)
    database.session.query(models_db.Vehicle).update({"enable_metric_history": True})
    database.session.commit()
    recorder = recorder_module.MetricRecorder(session_factory=database)
    recorder.process("CAR1", "v.b.soc", "50", _at(0))
    database.away = True
    assert recorder.flush() == 0
    recorder.process("CAR1", "v.b.soc", "40", _at(10))
    assert recorder.flush() == 0
    database.away = False
    assert recorder.flush() == 2
    rows = database.session.query(history_models.MetricSample).order_by(history_models.MetricSample.timestamp).all()
    assert [r.value for r in rows] == [50.0, 40.0]
    assert recorder._dropped == 0

    # A vehicle deleted while its batch was held does not come back with it.
    recorder.process("CAR1", "v.b.soc", "30", _at(20))
    rows, ends, vehicles = recorder._rows, recorder._ends, dict(recorder._vehicles)
    recorder._rows, recorder._ends = [], []
    recorder.forget("CAR1")
    recorder._take_back(rows, ends, vehicles)
    assert recorder._rows == []


def test_a_history_record_is_refused_loudly_when_it_may_be_sent_again(database, monkeypatch):
    from app.crud import historical_data

    vehicle = database.session.query(models_db.Vehicle).one()
    monkeypatch.setattr(database.session, "commit", lambda: (_ for _ in ()).throw(_refused()))
    with pytest.raises(OperationalError):
        historical_data.save_historical_data(database.session, vehicle, data_payload="x",
                                             record_type="*-Test", timestamp=T0, record_number=1)


def test_a_history_record_nothing_can_store_is_dropped(database):
    from app.crud import historical_data

    vehicle = database.session.query(models_db.Vehicle).one()
    assert historical_data.save_historical_data(database.session, vehicle, data_payload="x", record_type="*-Test",
                                                timestamp=T0, record_number=2**40) is None
    saved = historical_data.save_historical_data(database.session, vehicle, data_payload="a\x00b",
                                                 record_type="*-Test", timestamp=T0, record_number=1)
    assert saved.data_payload == "ab"


# --- telling the two kinds of failure apart ---------------------------------------------

def test_what_counts_as_unavailable():
    assert db_errors.is_db_unavailable(_refused())
    assert db_errors.is_db_unavailable(InterfaceError("x", {}, Exception()))
    assert db_errors.is_db_unavailable(PoolTimeoutError())
    assert not db_errors.is_db_unavailable(IntegrityError("x", {}, Exception()))
    assert not db_errors.is_db_unavailable(ValueError())


def test_an_outage_is_one_line_not_a_traceback_per_message(caplog):
    db_errors._logged_at.clear()
    logger = logging.getLogger("outage")
    for _ in range(100):
        db_errors.log_db_unavailable(logger, "test", _refused())
    assert len(caplog.records) == 1
    assert "connection refused" in caplog.text and "Traceback" not in caplog.text


@pytest.mark.parametrize("seconds", [10**18, -10**18])
def test_an_absurd_relative_time_cannot_overflow(seconds):
    assert datetime.datetime.now(datetime.timezone.utc) + bounded_seconds(seconds)


def test_the_metrics_subscriber_drops_oversized_values(monkeypatch):
    from app import mqtt_metrics_subscriber as module

    stored = []
    monkeypatch.setattr(module.mqtt_topic_auth, "topic_vehicle_speaks_mqtt", lambda *a, **k: True)
    monkeypatch.setattr(module.metrics_manager, "update_metric", lambda *a: stored.append(a))
    subscriber = module.MqttMetricsSubscriber()
    subscriber._on_message(None, None, SimpleNamespace(
        topic="ovms/owner/CAR1/metric/x/y", payload=b"1" * (subscriber.MAX_METRIC_PAYLOAD_BYTES + 1), retain=True))
    assert stored == []


def test_a_custom_record_blocklist_survives_the_outage(database, monkeypatch):
    from app.utils import data_record_blocklist as module

    monkeypatch.setattr(module, "_cache", (1.0, {"Mine"}))
    assert module.get_record_blocklist(_Away()) == {"Mine"}


def test_a_configuration_mistake_is_no_dead_iphone():
    from app.services import apns_client

    assert apns_client.DEAD_TOKEN_REASONS == {"Unregistered"}


# --- found by the second review ----------------------------------------------------------

def test_the_pass_does_not_end_a_charge_whose_end_still_waits(database, charges):
    """The database comes back in the middle of the pass: the waiting end is not written
    yet, and the session looks idle."""
    now = datetime.datetime.now(datetime.timezone.utc)
    start, end = now - datetime.timedelta(minutes=90), now - datetime.timedelta(minutes=60)
    charges.process_metric("CAR1", "v.c.charging", "yes", start)
    database.away = True
    charges.process_metric("CAR1", "v.c.charging", "no", end)
    database.away = False
    failing = charges._apply_edges
    charges._apply_edges = lambda *a: (_ for _ in ()).throw(_refused())
    charges.check_for_stale_sessions(database.session)
    assert _logs(database)[0].end_time is None
    charges._apply_edges = failing
    charges.check_for_stale_sessions(database.session)
    assert as_utc(_logs(database)[0].end_time) == end


def test_a_charge_written_late_keeps_its_energy(database, charges):
    charges.send("v.b.soc", "20", 0)
    database.away = True
    charges.send("v.c.charging", "yes", 1)
    charges.send("v.c.kwh", "5.0", 25)
    charges.send("v.c.charging", "no", 30)
    database.away = False
    charges.send("v.b.soc", "40", 31)
    assert _logs(database)[0].energy_added_kwh == 5.0


def test_an_event_change_right_after_an_edit_survives_the_outage(database):
    manager = EventManager()

    def send(name, value, minute):
        database.metrics[name] = value
        manager.process_metric("CAR1", name, value, _at(minute))

    send("v.e.hvac", "no", 0)
    send("v.e.hvac", "yes", 5)
    manager.invalidate("CAR1")  # the vehicle was edited: no cached answer to fall back on
    database.away = True
    send("v.b.soc", "59", 14)
    send("v.e.hvac", "no", 15)
    send("v.b.soc", "58", 16)
    database.away = False
    send("v.b.soc", "57", 20)
    event, = _events(database)
    assert as_utc(event.end_time) == _at(15)
