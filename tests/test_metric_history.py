"""Metric history: sampling, heartbeat and silence, V2/V3 precedence, the writer,
deletion, reading (gaps, thinning, daily rows), the API and the per-vehicle opt-in."""

import datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.database import Base
from app.models import db as models_db
from app.services.charge_logger import models as charge_models  # noqa: F401 (maps Vehicle)
from app.services.metric_history import definitions, models, query
from app.services.metric_history import recorder as recorder_module
from app.services.metric_history.recorder import MetricRecorder

UTC = datetime.timezone.utc
T0 = datetime.datetime(2026, 11, 4, 8, 0, tzinfo=UTC)


def _at(minutes: float) -> datetime.datetime:
    return T0 + datetime.timedelta(minutes=minutes)


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    for name, value in {
        "METRIC_HISTORY_ENABLED": True,
        "METRIC_HISTORY_RETENTION_DAYS": 90,
        "METRIC_HISTORY_DAILY_RETENTION_DAYS": 0,
        "METRIC_HISTORY_MIN_INTERVAL_SECONDS": 300,
        "METRIC_HISTORY_ACTIVE_INTERVAL_SECONDS": 60,
        "METRIC_HISTORY_HEARTBEAT_SECONDS": 3600,
        "METRIC_HISTORY_SILENCE_SECONDS": 1200,
        "METRIC_HISTORY_V2_FALLBACK_SECONDS": 900,
    }.items():
        monkeypatch.setattr(settings, name, value)


@pytest.fixture()
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    owner = models_db.User(username="owner", email="owner@example.invalid",
                           hashed_password="x", is_active=True, is_admin=False)
    session.add(owner)
    session.commit()
    for vid, protocol in (("CAR1", "v3"), ("V2CAR", "v2"), ("BOTH", "both")):
        session.add(models_db.Vehicle(vehicle_id=vid, owner_id=owner.id, protocol=protocol,
                                      encrypted_server_password=b"x", enable_metric_history=True))
    session.commit()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def clock(monkeypatch):
    """The monotonic clock the V2 fallback is measured on."""
    now = {"t": 1000.0}
    monkeypatch.setattr(recorder_module.time, "monotonic", lambda: now["t"])
    return now


@pytest.fixture()
def rec(db, clock):
    return MetricRecorder(session_factory=lambda: db)


def _pending(rec):
    return [(r.vehicle_id, r.metric, r.timestamp, r.value) for r in rec._rows]


def _soc(rec, value, minutes, vehicle="CAR1", **kw):
    rec.process(vehicle, "v.b.soc", str(value), _at(minutes), **kw)


# --------------------------------------------------------------- sampling


def test_first_value_is_written_and_a_repeat_is_not(rec):
    _soc(rec, 80, 0)
    for minute in range(1, 30):
        _soc(rec, 80.2, minute)   # within the 0.5 deadband
    assert _pending(rec) == [("CAR1", "v.b.soc", _at(0), 80.0)]


def test_a_change_inside_the_interval_is_held_and_written_with_its_own_time(rec):
    _soc(rec, 80, 0)
    _soc(rec, 79, 1)
    _soc(rec, 78, 2)              # the newest held value wins
    assert len(_pending(rec)) == 1
    rec.tick(_at(4))              # interval not over
    assert len(_pending(rec)) == 1
    rec.tick(_at(5))
    assert _pending(rec)[-1] == ("CAR1", "v.b.soc", _at(2), 78.0)


def test_a_change_back_into_the_deadband_drops_what_was_held(rec):
    _soc(rec, 80, 0)
    _soc(rec, 79, 1)
    _soc(rec, 80.1, 2)
    rec.tick(_at(6))
    assert [p[3] for p in _pending(rec) if p[1] == "v.b.soc"] == [80.0]


def test_a_change_after_the_interval_is_written_at_once(rec):
    _soc(rec, 80, 0)
    _soc(rec, 78, 5)
    assert _pending(rec)[-1] == ("CAR1", "v.b.soc", _at(5), 78.0)


def test_driving_or_charging_shortens_the_interval(rec):
    rec.process("CAR1", "v.c.charging", "yes", _at(0))
    _soc(rec, 20, 0)
    _soc(rec, 21, 1)
    _soc(rec, 22, 2)
    assert [p[3] for p in _pending(rec)] == [20.0, 21.0, 22.0]
    rec.process("CAR1", "v.c.charging", "no", _at(3))
    _soc(rec, 23, 4)
    assert [p[3] for p in _pending(rec)] == [20.0, 21.0, 22.0]


def test_unrecorded_and_unparseable_metrics_write_nothing(rec):
    rec.process("CAR1", "v.p.latitude", "49.1", _at(0))
    rec.process("CAR1", "v.b.soc", "n/a", _at(0))
    rec.process("CAR1", "v.b.soc", None, _at(0))
    rec.process("CAR1", "v.b.soc", "nan", _at(0))
    assert _pending(rec) == []


# ------------------------------------------------- heartbeat and silence


def test_heartbeat_repeats_an_unchanged_value_while_the_vehicle_is_heard(rec):
    rec.process("CAR1", "v.b.soh", "93.5", _at(0))
    # The module keeps talking, the SOH does not change.
    for minute in range(10, 71, 10):
        rec.process("CAR1", "m.monotonic", str(minute), _at(minute))
        rec.tick(_at(minute))
    soh = [p for p in _pending(rec) if p[1] == "v.b.soh"]
    assert soh == [("CAR1", "v.b.soh", _at(0), 93.5), ("CAR1", "v.b.soh", _at(60), 93.5)]


def test_silence_closes_the_line_at_the_last_contact_once(rec):
    rec.process("CAR1", "v.b.soh", "93.5", _at(0))
    rec.process("CAR1", "m.monotonic", "1", _at(25))
    rec.tick(_at(30))
    rec.tick(_at(50))             # silent for 25 min
    rec.tick(_at(80))
    soh = [p for p in _pending(rec) if p[1] == "v.b.soh"]
    assert soh == [("CAR1", "v.b.soh", _at(0), 93.5), ("CAR1", "v.b.soh", _at(25), 93.5)]


def test_no_closing_row_right_after_the_last_row(rec):
    # A closing row a few ms after the last row would only repeat it.
    burst = _at(0) + datetime.timedelta(milliseconds=3)
    _soc(rec, 42, 0)
    rec.process("CAR1", "m.monotonic", "1", burst)
    rec.tick(_at(30))             # silent: the line closes
    assert _pending(rec) == [("CAR1", "v.b.soc", _at(0), 42.0)]
    assert rec._rows[0].ends_line          # that row ends the line instead
    _soc(rec, 41, 40)
    rec.process("CAR1", "m.monotonic", "2", burst + datetime.timedelta(minutes=40))
    rec.tick(_at(41), final=True)
    assert [p[2] for p in _pending(rec)] == [_at(0), _at(40)]


def test_no_heartbeat_for_a_vehicle_not_heard(rec):
    rec.process("CAR1", "v.b.soh", "93.5", _at(0))
    rec.tick(_at(30))             # silence: closes at 0, nothing new
    rec.tick(_at(200))
    assert len([p for p in _pending(rec) if p[1] == "v.b.soh"]) == 1


def test_shutdown_writes_what_is_held_and_closes_the_line(rec, db):
    rec.process("CAR1", "v.b.soh", "93.5", _at(0))
    _soc(rec, 80, 0)
    _soc(rec, 78, 2)              # held: its interval is not over
    rec.process("CAR1", "m.monotonic", "1", _at(3))
    rec.tick(_at(3), final=True)
    assert ("CAR1", "v.b.soc", _at(2), 78.0) in _pending(rec)
    assert ("CAR1", "v.b.soh", _at(3), 93.5) in _pending(rec)
    rec.stop()                    # never started: the final pass and the flush
    assert rec._rows == []
    assert db.query(models.MetricSample).count() == 5   # 0, 0, the held 78 and both closings


def test_a_retained_value_is_neither_a_sample_nor_a_seed(rec):
    # A retained value may be stale on the broker.
    rec.process("CAR1", "v.b.soh", "93.5", _at(0), retained=True)
    rec.tick(_at(1))
    rec.process("CAR1", "m.monotonic", "1", _at(3))
    rec.tick(_at(3))
    rec.tick(_at(70))
    assert _pending(rec) == []


def test_a_restart_resumes_from_the_last_stored_row(rec, db):
    vid = _vehicle_id(db)
    _insert(db, vid, "v.b.soh", [(_at(-30), 93.5)])
    _insert(db, vid, "v.b.soc", [(_at(-1), 22.0)])
    rec.process("CAR1", "v.b.soc", "68", _at(0), retained=True)   # stale on the broker
    rec.process("CAR1", "m.monotonic", "1", _at(0))
    rec.refresh()
    _soc(rec, 22.2, 1)                     # live, within the deadband of the stored 22
    rec.process("CAR1", "m.monotonic", "2", _at(31))
    rec.tick(_at(31))                      # the SOH's heartbeat, an hour after its row
    assert _pending(rec) == [("CAR1", "v.b.soh", _at(31), 93.5)]
    rec.tick(_at(31), final=True)          # shutdown: closes the SoC at the last contact
    assert ("CAR1", "v.b.soc", _at(31), 22.2) in _pending(rec)
    assert 68.0 not in [p[3] for p in _pending(rec)]


def test_a_value_heard_live_before_the_seed_is_kept(rec, db):
    _insert(db, _vehicle_id(db), "v.b.soc", [(_at(-60), 50.0)])
    _soc(rec, 40, 0)
    rec.refresh()
    _soc(rec, 40.2, 6)
    assert _pending(rec) == [("CAR1", "v.b.soc", _at(0), 40.0)]


def test_a_retained_value_never_overrides_a_live_one(rec):
    _soc(rec, 50, 0)
    rec.process("CAR1", "v.b.soc", "90", _at(1), retained=True)
    rec.process("CAR1", "m.monotonic", "1", _at(70))
    rec.tick(_at(70))
    assert [p[3] for p in _pending(rec)] == [50.0, 50.0]


# ------------------------------------------------------------- V2 vs V3


def test_v2_values_of_a_v3_vehicle_are_ignored(rec):
    _soc(rec, 70, 0, source="v2", protocol="v3")
    assert _pending(rec) == []


def test_v2_values_of_a_v2_vehicle_are_recorded(rec):
    _soc(rec, 70, 0, vehicle="V2CAR", source="v2", protocol="v2")
    assert _pending(rec) == [("V2CAR", "v.b.soc", _at(0), 70.0)]


def test_both_records_v2_only_after_v3_went_silent(rec, clock):
    _soc(rec, 70, 0, vehicle="BOTH")                      # V3
    clock["t"] += 600
    _soc(rec, 60, 10, vehicle="BOTH", source="v2", protocol="both")
    assert [p[3] for p in _pending(rec)] == [70.0]
    clock["t"] += 400                                      # V3 silent 1000 s
    _soc(rec, 60, 17, vehicle="BOTH", source="v2", protocol="both")
    assert [p[3] for p in _pending(rec)] == [70.0, 60.0]
    _soc(rec, 50, 30, vehicle="BOTH")                      # V3 back: V2 out again
    clock["t"] += 10
    _soc(rec, 40, 40, vehicle="BOTH", source="v2", protocol="both")
    assert [p[3] for p in _pending(rec)] == [70.0, 60.0, 50.0]


def test_both_takes_no_v2_right_after_the_start_before_v3_spoke(rec, clock):
    _soc(rec, 60, 0, vehicle="BOTH", source="v2", protocol="both")
    assert _pending(rec) == []
    clock["t"] += 900                                      # V3 silent since the start
    _soc(rec, 60, 15, vehicle="BOTH", source="v2", protocol="both")
    assert [p[3] for p in _pending(rec)] == [60.0]


def test_v2_status_frame_in_miles_becomes_km_and_zero_means_unknown():
    msg = SimpleNamespace(units="M", soc=80.0, estimated_range=100.0, ideal_range=0.0,
                          battery_soh_percent=0.0, vehicle_cac100_ah=None, battery_voltage=0.0,
                          battery_current=-3.0)
    values = definitions.v2_status_values(msg)
    assert values["v.b.range.est"] == pytest.approx(160.9344)
    assert values["v.b.range.ideal"] == 0.0        # an empty battery is a reading
    assert values["v.b.soh"] is None and values["v.b.voltage"] is None
    # Charging is the charge log's: not in the history.
    assert "v.c.kwh" not in values and "v.c.power" not in values


def test_v2_environment_frame_takes_the_unit_of_the_status_frame():
    msg = SimpleNamespace(temp_battery_c=21.0, temp_ambient_c=5.0, temp_cabin_c=None,
                          vehicle_12v_line_voltage=0.0, odometer_10th_unit=123450,
                          vehicle_12v_current=0.0)
    values = definitions.v2_environment_values(msg, "M")
    assert values["v.b.12v.current"] == 0.0      # the recorder decides (ZERO_NEEDS_HISTORY)
    assert values["v.p.odometer"] == pytest.approx(12345 * 1.609344)
    assert values["v.b.12v.voltage"] is None


# ------------------------------------------------------------- the writer


def test_flush_writes_rows_and_the_daily_aggregate(rec, db):
    rec.process("CAR1", "v.c.charging", "yes", _at(0))
    for minute, value in ((0, 20), (1, 30), (2, 25)):
        _soc(rec, value, minute)
    assert rec.flush() == 3
    _soc(rec, 40, 3)
    assert rec.flush() == 1
    rows = db.query(models.MetricSample).order_by(models.MetricSample.timestamp).all()
    assert [r.value for r in rows] == [20.0, 30.0, 25.0, 40.0]
    daily = db.query(models.MetricDaily).one()
    assert (daily.min_value, daily.max_value, daily.sample_count, daily.last_value) == (20.0, 40.0, 4, 40.0)
    assert daily.sum_value == 115.0


def test_rows_of_an_unknown_vehicle_are_dropped(rec, db):
    _soc(rec, 50, 0, vehicle="GHOST")
    assert rec.flush() == 0
    assert db.query(models.MetricSample).count() == 0


def test_a_vehicle_registered_again_does_not_inherit_what_was_held(rec, db):
    _soc(rec, 50, 0)
    rec.flush()
    old = db.query(models_db.Vehicle).filter_by(vehicle_id="CAR1").one()
    owner_id = old.owner_id
    db.delete(old)
    db.commit()
    db.add(models_db.Vehicle(vehicle_id="CAR1", owner_id=owner_id, protocol="v3",
                             encrypted_server_password=b"x", id=999, enable_metric_history=True))
    db.commit()
    # Without forget(): the identity check still catches it.
    rec.process("CAR1", "m.monotonic", "1", _at(70))
    rec.tick(_at(70))             # heartbeat of the old car's SOC
    assert rec.flush() == 0
    assert db.query(models.MetricSample).filter_by(vehicle_id_fk=999).count() == 0


def test_forget_drops_held_state_and_pending_rows(rec):
    _soc(rec, 50, 0)
    rec.forget("car1")
    assert _pending(rec) == []
    assert "CAR1" not in rec._vehicles


def test_disabled_records_nothing(rec, monkeypatch):
    monkeypatch.setattr(settings, "METRIC_HISTORY_ENABLED", False)
    _soc(rec, 50, 0)
    assert _pending(rec) == []


# ------------------------------------------------------------- deletion


def _seed_rows(db, vehicle_id="CAR1"):
    vehicle = db.query(models_db.Vehicle).filter_by(vehicle_id=vehicle_id).one()
    db.add(models.MetricSample(vehicle_id_fk=vehicle.id, metric="v.b.soc", timestamp=T0, value=1.0))
    db.add(models.MetricDaily(vehicle_id_fk=vehicle.id, metric="v.b.soc", day=T0.date(),
                              min_value=1, max_value=1, sum_value=1, sample_count=1,
                              last_value=1, last_at=T0))
    db.commit()
    return vehicle


def test_deleting_the_vehicle_deletes_its_rows(db):
    vehicle = _seed_rows(db)
    _seed_rows(db, "V2CAR")
    db.delete(vehicle)
    db.commit()
    assert db.query(models.MetricSample).count() == 1
    assert db.query(models.MetricDaily).count() == 1


def test_deleting_the_account_deletes_the_rows_of_its_vehicles(db):
    _seed_rows(db)
    owner = db.query(models_db.User).filter_by(username="owner").one()
    db.delete(owner)
    db.commit()
    assert db.query(models.MetricSample).count() == 0
    assert db.query(models.MetricDaily).count() == 0


def test_crud_delete_vehicle_forgets_the_recorder_state(db, monkeypatch):
    from app import crud
    forgotten = []
    monkeypatch.setattr(recorder_module.metric_recorder, "forget", lambda *ids: forgotten.extend(ids))
    vehicle = _seed_rows(db)
    crud.vehicle.delete_vehicle(db, vehicle.id)
    assert forgotten == ["CAR1"]
    assert db.query(models.MetricSample).count() == 0


# ---------------------------------------------------------------- reading


def _vehicle_id(db, vid="CAR1"):
    return db.query(models_db.Vehicle).filter_by(vehicle_id=vid).one().id


def _insert(db, vid, metric, points):
    for ts, value, *ends in points:
        db.add(models.MetricSample(vehicle_id_fk=vid, metric=metric, timestamp=ts, value=value,
                                   ends_line=bool(ends and ends[0])))
    db.commit()


def test_a_gap_longer_than_the_heartbeat_is_a_null(db):
    vid = _vehicle_id(db)
    _insert(db, vid, "v.b.soc", [(_at(0), 80.0), (_at(60), 80.0), (_at(300), 70.0)])
    series = query.read_series(db, vid, "v.b.soc", _at(-1), _at(400))
    values = [p[1] for p in series["points"]]
    assert series["resolution"] == "raw"
    assert values == [80.0, 80.0, None, 70.0]


def test_a_row_that_ends_its_line_breaks_it_however_soon_the_next_comes(db):
    # Silent for 20 min, heard again after 30: within the gap limit, a held value
    # before the mark.
    vid = _vehicle_id(db)
    _insert(db, vid, "v.b.soc", [(_at(0), 80.0), (_at(10), 79.0, True), (_at(40), 77.0)])
    values = [p[1] for p in query.read_series(db, vid, "v.b.soc", _at(-1), _at(60))["points"]]
    assert values == [80.0, 79.0, None, 77.0]


def test_a_last_row_that_ends_its_line_is_not_carried_to_now(db):
    vid = _vehicle_id(db)
    _insert(db, vid, "v.b.soc", [(_at(0), 80.0), (_at(10), 79.0, True)])
    points = query.read_series(db, vid, "v.b.soc", _at(-1), _at(30))["points"]
    assert [p[1] for p in points] == [80.0, 79.0, None]


def test_the_range_is_not_entered_from_a_row_that_ends_its_line(db):
    vid = _vehicle_id(db)
    _insert(db, vid, "v.b.soh", [(_at(-30), 93.0, True), (_at(30), 92.5)])
    series = query.read_series(db, vid, "v.b.soh", _at(0), _at(60))
    assert [p[1] for p in series["points"]] == [92.5]
    assert series["entered_at"] is None


def test_the_closing_row_ends_the_line(rec, db):
    _soc(rec, 42, 0)
    rec.process("CAR1", "m.monotonic", "1", _at(10))
    rec.tick(_at(31))                         # silent for 21 min: closes at 10
    _soc(rec, 41, 40)                         # back after 30 min
    rec.flush()
    rows = db.query(models.MetricSample).order_by(models.MetricSample.timestamp).all()
    assert [(r.value, r.ends_line) for r in rows] == [(42.0, False), (42.0, True), (41.0, False)]
    values = [p[1] for p in query.read_series(db, _vehicle_id(db), "v.b.soc", _at(-1), _at(50))["points"]]
    assert values == [42.0, 42.0, None, 41.0]


@pytest.mark.parametrize("flush_first", [False, True])
def test_a_skipped_close_marks_the_last_row_pending_or_stored(rec, db, flush_first):
    burst = _at(0) + datetime.timedelta(milliseconds=3)
    _soc(rec, 42, 0)
    rec.process("CAR1", "m.monotonic", "1", burst)
    if flush_first:
        rec.flush()
    rec.tick(_at(30))
    rec.flush()
    rows = db.query(models.MetricSample).all()
    assert [(r.value, r.ends_line) for r in rows] == [(42.0, True)]


def test_the_range_is_entered_with_the_value_held_before_it(db):
    vid = _vehicle_id(db)
    _insert(db, vid, "v.b.soh", [(_at(-30), 93.0), (_at(30), 92.5)])
    series = query.read_series(db, vid, "v.b.soh", _at(0), _at(60))
    assert series["points"][0] == [_at(0).isoformat().replace("+00:00", "Z"), 93.0]
    assert len(series["points"]) == 2
    # The tooltip names the reading, not the edge of the range.
    assert series["entered_at"] == _at(-30).isoformat().replace("+00:00", "Z")
    assert query.read_series(db, vid, "v.b.soh", _at(-40), _at(60))["entered_at"] is None


def test_thinning_keeps_the_peak(db):
    vid = _vehicle_id(db)
    points = [(_at(m), 50.0) for m in range(2000)]
    points[1234] = (_at(1234), 99.0)
    _insert(db, vid, "v.b.soc", points)
    series = query.read_series(db, vid, "v.b.soc", _at(0), _at(2000), max_points=100)
    values = [p[1] for p in series["points"]]
    assert len(values) <= 100
    assert 99.0 in values


def test_a_range_past_the_raster_is_answered_from_the_daily_table(db):
    vid = _vehicle_id(db)
    today = datetime.datetime.now(UTC)
    for days_ago in (400, 399, 397):
        day = (today - datetime.timedelta(days=days_ago)).date()
        db.add(models.MetricDaily(vehicle_id_fk=vid, metric="v.b.soh", day=day,
                                  min_value=90, max_value=94, sum_value=184, sample_count=2,
                                  last_value=92, last_at=today))
    db.commit()
    series = query.read_series(db, vid, "v.b.soh", today - datetime.timedelta(days=500), today)
    assert series["resolution"] == "daily"
    assert [p[1] for p in series["points"]] == [92.0, 92.0, None, 92.0]


def test_purge_honours_both_retentions(db, monkeypatch):
    vid = _vehicle_id(db)
    now = datetime.datetime.now(UTC)
    _insert(db, vid, "v.b.soc", [(now - datetime.timedelta(days=91), 1.0),
                                 (now - datetime.timedelta(days=89), 2.0)])
    db.add(models.MetricDaily(vehicle_id_fk=vid, metric="v.b.soc",
                              day=(now - datetime.timedelta(days=1000)).date(),
                              min_value=1, max_value=1, sum_value=1, sample_count=1,
                              last_value=1, last_at=now))
    db.commit()
    assert query.purge(db, now) == 1
    assert db.query(models.MetricDaily).count() == 1      # 0 = kept for good
    monkeypatch.setattr(settings, "METRIC_HISTORY_DAILY_RETENTION_DAYS", 365)
    assert query.purge(db, now) == 1
    assert db.query(models.MetricDaily).count() == 0


# --------------------------------------------------------------------- API


def _request():
    return SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))


def test_api_answers_a_foreign_vehicle_like_a_missing_one(db):
    from app.routers.api import metric_history as api
    stranger = models_db.User(username="stranger", email="s@example.invalid",
                              hashed_password="x", is_active=True, is_admin=False)
    db.add(stranger)
    db.commit()
    for vehicle in ("CAR1", "NOPE"):
        with pytest.raises(HTTPException) as exc:
            api.get_metric_history(vehicle, "v.b.soc", _request(), from_=None, to=None,
                                   max_points=500, db=db, current_user=stranger)
        assert (exc.value.status_code, exc.value.detail) == (404, "vehicle_not_found")


def test_api_admin_without_a_grant_is_refused(db):
    from app.routers.api import metric_history as api
    admin = models_db.User(username="admin", email="a@example.invalid",
                           hashed_password="x", is_active=True, is_admin=True)
    db.add(admin)
    db.commit()
    with pytest.raises(HTTPException) as exc:
        api.list_history_metrics("CAR1", _request(), db=db, current_user=admin)
    assert exc.value.status_code == 404


def test_api_owner_reads_the_series(db):
    from app.routers.api import metric_history as api
    owner = db.query(models_db.User).filter_by(username="owner").one()
    vid = _vehicle_id(db)
    now = datetime.datetime.now(UTC)
    _insert(db, vid, "v.b.soc", [(now - datetime.timedelta(hours=2), 55.0)])
    series = api.get_metric_history("car1", "v.b.soc", _request(), from_=None, to=None,
                                    max_points=500, db=db, current_user=owner)
    assert series["unit"] == "%" and [p[1] for p in series["points"]] == [55.0]
    with pytest.raises(HTTPException) as exc:
        api.get_metric_history("CAR1", "v.p.latitude", _request(), from_=None, to=None,
                               max_points=500, db=db, current_user=owner)
    assert exc.value.status_code == 404


def test_thinning_finds_no_gap_in_data_that_has_none(db):
    """Gaps are decided before thinning, so thinned dense data shows none."""
    vid = _vehicle_id(db)
    start = datetime.datetime.now(UTC) - datetime.timedelta(days=31)
    _insert(db, vid, "v.b.soc", [(start + datetime.timedelta(minutes=5 * i), float(i % 50))
                                 for i in range(30 * 24 * 12)])
    series = query.read_series(db, vid, "v.b.soc", start, start + datetime.timedelta(days=30),
                               max_points=600)
    values = [p[1] for p in series["points"]]
    assert len(values) <= 600
    assert None not in values


def test_thinning_keeps_a_real_gap_where_it_is(db):
    vid = _vehicle_id(db)
    start = datetime.datetime.now(UTC) - datetime.timedelta(days=31)
    hole_from = start + datetime.timedelta(days=10)
    hole_to = hole_from + datetime.timedelta(hours=10)
    rows = [(start + datetime.timedelta(minutes=5 * i), 50.0) for i in range(30 * 24 * 12)]
    rows = [r for r in rows if not hole_from <= r[0] < hole_to]
    _insert(db, vid, "v.b.soc", rows)
    series = query.read_series(db, vid, "v.b.soc", start, start + datetime.timedelta(days=30),
                               max_points=600)
    points = series["points"]
    nulls = [i for i, p in enumerate(points) if p[1] is None]
    assert len(nulls) == 1
    before = datetime.datetime.fromisoformat(points[nulls[0] - 1][0].replace("Z", "+00:00"))
    after = datetime.datetime.fromisoformat(points[nulls[0] + 1][0].replace("Z", "+00:00"))
    # The line ends at the last row before the hole and starts again at the first after it.
    assert hole_from - datetime.timedelta(minutes=5) <= before < hole_from
    assert hole_to <= after < hole_to + datetime.timedelta(minutes=5)


@pytest.mark.parametrize("from_, to", [
    (None, datetime.datetime(1, 1, 1, tzinfo=UTC)),
    (datetime.datetime(1, 1, 1, tzinfo=UTC), datetime.datetime(1, 1, 2, tzinfo=UTC)),
    (datetime.datetime(9999, 12, 30, tzinfo=UTC), datetime.datetime(9999, 12, 31, tzinfo=UTC)),
])
def test_api_refuses_times_near_the_ends_of_the_calendar(db, from_, to):
    """Times at the ends of the calendar are refused with 422, not an overflow."""
    from app.routers.api import metric_history as api
    owner = db.query(models_db.User).filter_by(username="owner").one()
    with pytest.raises(HTTPException) as exc:
        api.get_metric_history("CAR1", "v.b.soc", _request(), from_=from_, to=to,
                               max_points=500, db=db, current_user=owner)
    assert (exc.value.status_code, exc.value.detail) == (422, "time_out_of_range")


def _set_owner_zone(db, name):
    owner = db.query(models_db.User).filter_by(username="owner").one()
    owner.timezone = name
    db.commit()


def test_a_day_is_the_owners_calendar_day(rec, db):
    """A daily row is the owner's calendar day, not the UTC day."""
    _set_owner_zone(db, "Pacific/Auckland")
    t = datetime.datetime(2026, 11, 4, 20, 0, tzinfo=UTC)
    rec.process("CAR1", "v.b.soc", "50", t)
    assert rec.flush() == 1
    assert db.query(models.MetricDaily).one().day == datetime.date(2026, 11, 5)


def test_an_unknown_zone_counts_as_utc(rec, db):
    _set_owner_zone(db, "Mars/Olympus_Mons")
    t = datetime.datetime(2026, 11, 4, 20, 0, tzinfo=UTC)
    rec.process("CAR1", "v.b.soc", "50", t)
    assert rec.flush() == 1
    assert db.query(models.MetricDaily).one().day == datetime.date(2026, 11, 4)


def test_the_daily_answer_cuts_the_range_in_the_owners_zone(db):
    from zoneinfo import ZoneInfo
    vid = _vehicle_id(db)
    today = datetime.datetime.now(UTC)
    zone = ZoneInfo("Pacific/Auckland")
    first = (today - datetime.timedelta(days=400)).astimezone(zone).date()
    for offset in (0, 1):
        db.add(models.MetricDaily(vehicle_id_fk=vid, metric="v.b.soh",
                                  day=first + datetime.timedelta(days=offset),
                                  min_value=90, max_value=94, sum_value=184, sample_count=2,
                                  last_value=92, last_at=today))
    db.commit()
    # The range starts on `first` in Auckland, which is the day before in UTC.
    start = datetime.datetime.combine(first, datetime.time(1, 0), zone)
    series = query.read_series(db, vid, "v.b.soh", start, today, zone=zone)
    assert series["resolution"] == "daily"
    assert series["timezone"] == "Pacific/Auckland"
    assert [p[0] for p in series["points"]] == [first.isoformat(),
                                                 (first + datetime.timedelta(days=1)).isoformat()]



# ------------------------------------------------- zero without a sensor


@pytest.mark.parametrize("metric", sorted(definitions.ZERO_NEEDS_HISTORY))
def test_a_zero_is_no_reading_until_the_vehicle_reported_another_value(rec, metric):
    rec.process("CAR1", metric, "0", _at(0))
    assert _pending(rec) == []
    rec.process("CAR1", metric, "4.5", _at(10))
    rec.process("CAR1", metric, "0", _at(20))      # a real 0 now: after the interval
    assert [p[3] for p in _pending(rec)] == [4.5, 0.0]


def test_a_retained_non_zero_value_makes_a_later_zero_a_reading(rec):
    rec.process("CAR1", "v.e.temp", "3.5", _at(0), retained=True)
    rec.process("CAR1", "v.e.temp", "0", _at(1))
    assert [p[3] for p in _pending(rec)] == [0.0]


def test_the_stored_history_counts_as_another_value(rec, db):
    vid = _vehicle_id(db)
    db.add(models.MetricDaily(vehicle_id_fk=vid, metric="v.b.12v.current", day=T0.date(),
                              min_value=-1.2, max_value=0.0, sum_value=-1.2, sample_count=2,
                              last_value=0.0, last_at=T0))
    db.commit()
    rec.process("CAR1", "v.e.temp", "0", _at(0))        # unknown yet: dropped
    rec.refresh()
    rec.process("CAR1", "v.b.12v.current", "0", _at(1))
    rec.process("CAR1", "v.e.temp", "0", _at(1))
    assert [(p[1], p[3]) for p in _pending(rec)] == [("v.b.12v.current", 0.0)]


def test_a_zero_of_other_metrics_is_a_reading(rec):
    rec.process("CAR1", "v.b.soc", "0", _at(0))
    assert [p[3] for p in _pending(rec)] == [0.0]


def test_charging_is_not_recorded(rec):
    for metric in ("v.c.power", "v.c.kwh"):
        rec.process("CAR1", metric, "11", _at(0))
    assert _pending(rec) == []


# ----------------------------------------------------------------- opt-in


def _opt(db, vid, enabled):
    v = db.query(models_db.Vehicle).filter_by(vehicle_id=vid).one()
    v.enable_metric_history = enabled
    db.commit()


def test_a_vehicle_that_has_not_opted_in_writes_nothing(rec, db):
    _opt(db, "CAR1", False)
    _soc(rec, 50, 0)
    assert rec.flush() == 0                       # the flush reads the flag with the rows
    _soc(rec, 60, 10)
    rec.tick(_at(10))
    assert _pending(rec) == [] and rec.flush() == 0
    assert db.query(models.MetricSample).count() == 0


def test_refresh_switches_the_recording_on_and_off(rec, db, monkeypatch):
    _opt(db, "CAR1", False)
    _soc(rec, 50, 0)
    rec.refresh()
    assert _pending(rec) == []                    # held values went with the switch
    _opt(db, "CAR1", True)
    monkeypatch.setattr(recorder_module, "ENABLED_RECHECK_SECONDS", 0)
    rec.refresh()
    _soc(rec, 55, 1)
    assert [p[3] for p in _pending(rec)] == [55.0]
    assert rec.flush() == 1


def test_switching_off_through_crud_drops_what_is_held_at_once(db, monkeypatch):
    held = MetricRecorder(session_factory=lambda: db)
    monkeypatch.setattr(recorder_module, "metric_recorder", held)
    from app import crud
    import app.crud.vehicle as crud_vehicle
    monkeypatch.setattr(crud_vehicle, "metric_recorder", held)
    _soc(held, 50, 0)
    vehicle = db.query(models_db.Vehicle).filter_by(vehicle_id="CAR1").one()
    from app.models import api as models_api
    crud.vehicle.update_vehicle(db, vehicle.id, models_api.VehicleUpdate(enable_metric_history=False))
    assert _pending(held) == []
    _soc(held, 60, 10)
    assert _pending(held) == []


def test_the_api_lists_the_opt_in_and_keeps_answering_what_was_recorded(db):
    from app.routers.api import metric_history as api
    owner = db.query(models_db.User).filter_by(username="owner").one()
    vid = _vehicle_id(db)
    now = datetime.datetime.now(UTC)
    _insert(db, vid, "v.b.soc", [(now - datetime.timedelta(hours=2), 55.0)])
    db.add(models.MetricDaily(vehicle_id_fk=vid, metric="v.b.soc", day=now.date(),
                              min_value=55, max_value=55, sum_value=55, sample_count=1,
                              last_value=55, last_at=now))
    _opt(db, "CAR1", False)
    listing = api.list_history_metrics("CAR1", _request(), db=db, current_user=owner)
    assert listing["recording"] is False
    assert [m["key"] for m in listing["metrics"] if m["recorded"]] == ["v.b.soc"]
    series = api.get_metric_history("CAR1", "v.b.soc", _request(), from_=None, to=None,
                                    max_points=500, db=db, current_user=owner)
    assert [p[1] for p in series["points"]] == [55.0]


def test_the_vehicle_api_hides_the_opt_in_while_the_server_records_nothing(db, monkeypatch):
    """OVMS Connect shows its switch only when the field is a bool."""
    from app.models.api import VehicleInfo
    vehicle = db.query(models_db.Vehicle).filter_by(vehicle_id="CAR1").one()
    assert VehicleInfo.model_validate(vehicle).enable_metric_history is True
    monkeypatch.setattr(settings, "METRIC_HISTORY_ENABLED", False)
    dumped = VehicleInfo.model_validate(vehicle).model_dump()
    assert dumped["enable_metric_history"] is None
    db.expire_all()
    assert vehicle.enable_metric_history is True      # stored opt-in untouched
