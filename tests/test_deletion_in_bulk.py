"""Deleting a vehicle must not load what it recorded: the rows go with one statement per
table, the ORM cascade stays for whatever arrives in between.
"""

import datetime
import threading

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event

from app import crud, lifespan, security
from app.database import Base, SessionLocal, engine, get_db
from app.main import app
from app.models import db as models_db
from app.security_manager import security_manager
from app.services.charge_logger.models import ChargeLog, ChargeLogPoint
from app.services.event_logger.models import VehicleEvent

NOW = datetime.datetime.now(datetime.timezone.utc)
RECORDED = (models_db.HistoricalData, ChargeLog, ChargeLogPoint, VehicleEvent)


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
    for model in (ChargeLogPoint, ChargeLog, VehicleEvent, models_db.HistoricalData, models_db.Vehicle,
                  models_db.ApiKey, models_db.SecurityEvent, models_db.User, models_db.BlockedIP,
                  models_db.SecurityFailure):
        db.query(model).delete()
    db.commit()
    security_manager.blocked_ips.clear()
    security_manager.failed_attempts.clear()
    yield


def _make_user(db, username, *, admin=False):
    user = models_db.User(username=username, email=f"{username}@example.com",
                          hashed_password=security.get_password_hash("CorrectHorse1!Battery"),
                          is_active=True, is_admin=admin)
    db.add(user)
    db.commit()
    return user


def _make_vehicle(db, owner, vehicle_id):
    vehicle = models_db.Vehicle(vehicle_id=vehicle_id, owner_id=owner.id, protocol="v3", encrypted_server_password=b"x")
    db.add(vehicle)
    db.flush()
    log = ChargeLog(vehicle_id_fk=vehicle.id, start_time=NOW)
    db.add(log)
    db.flush()
    for i in range(3):
        at = NOW + datetime.timedelta(minutes=i)
        db.add_all([
            models_db.HistoricalData(vehicle_id_fk=vehicle.id, vehicle_module_id_str=vehicle_id, timestamp=at,
                                     record_type="*-LOG-Trip", record_number=i, data_payload="x"),
            ChargeLogPoint(charge_log_id_fk=log.id, timestamp=at, soc=50.0),
            VehicleEvent(vehicle_id_fk=vehicle.id, kind="climate", start_time=at, last_activity=at),
        ])
    db.commit()
    return vehicle.id


def _counts(db):
    db.rollback()
    return [db.query(model).count() for model in RECORDED]


@pytest.fixture
def loaded():
    """Names of the recorded rows the ORM materialised."""
    seen = []

    def on_load(target, context):
        seen.append(type(target).__name__)

    for model in RECORDED:
        event.listen(model, "load", on_load)
    yield seen
    for model in RECORDED:
        event.remove(model, "load", on_load)


def test_a_deleted_vehicle_takes_its_rows_without_loading_them(db, loaded):
    owner = _make_user(db, "alice")
    gone, kept = _make_vehicle(db, owner, "GONE"), _make_vehicle(db, owner, "KEPT")
    db.expunge_all()

    assert crud.vehicle.delete_vehicle(db, gone).vehicle_id == "GONE"

    assert loaded == []
    assert _counts(db) == [3, 1, 3, 3]
    assert db.query(ChargeLog).one().vehicle_id_fk == kept
    assert [v.vehicle_id for v in db.query(models_db.Vehicle)] == ["KEPT"]


def test_a_deleted_account_takes_the_rows_of_all_its_vehicles(db, loaded):
    alice, bob = _make_user(db, "alice"), _make_user(db, "bob")
    _make_vehicle(db, alice, "ALICE1")
    _make_vehicle(db, alice, "ALICE2")
    kept = _make_vehicle(db, bob, "BOB1")
    alice_id = alice.id
    db.expunge_all()

    crud.user.delete_user(db, alice_id)

    assert loaded == []
    assert _counts(db) == [3, 1, 3, 3]
    assert db.query(models_db.HistoricalData.vehicle_id_fk).distinct().all() == [(kept,)]


def test_children_go_before_their_parents(db):
    """PostgreSQL and MySQL enforce the keys; SQLite here does not, so the order is checked."""
    owner = _make_user(db, "alice")
    vehicle_id = _make_vehicle(db, owner, "GONE")
    deletes = []

    def on_execute(conn, cursor, statement, parameters, context, executemany):
        if statement.startswith("DELETE FROM "):
            deletes.append(statement.split()[2])

    event.listen(engine, "before_cursor_execute", on_execute)
    try:
        crud.vehicle.delete_vehicle(db, vehicle_id)
    finally:
        event.remove(engine, "before_cursor_execute", on_execute)

    assert deletes.index("charge_log_points") < deletes.index("charge_logs") < deletes.index("vehicles")
    assert deletes.index("vehicle_events") < deletes.index("vehicles")
    assert deletes.index("historical_data") < deletes.index("vehicles")


def test_a_failed_deletion_keeps_the_recorded_rows(db, monkeypatch):
    """One transaction: the rows must not be gone while the vehicle is still there."""
    vehicle_id = _make_vehicle(db, _make_user(db, "alice"), "KEPT")
    monkeypatch.setattr(db, "commit", lambda: (_ for _ in ()).throw(RuntimeError("commit failed")))

    with pytest.raises(RuntimeError):
        crud.vehicle.delete_vehicle(db, vehicle_id)

    monkeypatch.undo()
    assert _counts(db) == [3, 1, 3, 3]


# --- not on the event loop ------------------------------------------------------------

@pytest.fixture
def client():
    def _get_db():
        session = SessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


def _spy_on_thread(monkeypatch, module, name):
    """Whether `name` ran on a thread with a running event loop."""
    import asyncio

    original, on_loop = getattr(module, name), []

    def spy(*args, **kwargs):
        try:
            asyncio.get_running_loop()
            on_loop.append(threading.current_thread().name)
        except RuntimeError:
            on_loop.append(None)
        return original(*args, **kwargs)

    monkeypatch.setattr(module, name, spy)
    return on_loop


def test_the_api_deletes_a_vehicle_off_the_loop(client, db, monkeypatch):
    alice = _make_user(db, "alice")
    _, key = crud.apikey.create_api_key(db=db, user_id=alice.id, name="test")
    vehicle_id = _make_vehicle(db, alice, "GONE")
    on_loop = _spy_on_thread(monkeypatch, crud.vehicle, "delete_vehicle")

    response = client.delete(f"/api/v1/vehicles/{vehicle_id}", headers={"X-API-Key": key})

    assert response.status_code == 204
    assert on_loop == [None]
    assert _counts(db) == [0, 0, 0, 0]


def test_the_api_deletes_an_account_off_the_loop_and_still_answers_with_it(client, db, monkeypatch):
    root, alice = _make_user(db, "root", admin=True), _make_user(db, "alice")
    _, key = crud.apikey.create_api_key(db=db, user_id=root.id, name="test")
    _make_vehicle(db, alice, "GONE")
    on_loop = _spy_on_thread(monkeypatch, crud.user, "delete_user")

    response = client.delete(f"/api/v1/users/{alice.id}", headers={"X-API-Key": key})

    assert response.status_code == 200 and response.json()["username"] == "alice"
    assert on_loop == [None]
    assert _counts(db) == [0, 0, 0, 0]


# --- the broadcaster's transaction ----------------------------------------------------

def test_the_broadcaster_leaves_no_transaction_open(db):
    """Its session lives as long as the process, so no transaction may stay open."""
    _make_vehicle(db, _make_user(db, "alice"), "CAR1")
    session = SessionLocal()
    try:
        built = lifespan._build_live_payloads(session, ["CAR1"])
        assert not session.in_transaction()
        assert built["CAR1"][0]
    finally:
        session.close()
