"""Waiting for a module's answer must not cost a database connection, and is bounded.
"""

import asyncio
import re

import pytest
from fastapi.testclient import TestClient

from app import crud, security
from app.config import settings
from app.database import Base, SessionLocal, engine, get_db
from app.main import app
from app.models import api as models_api
from app.models import db as models_db
from app.routers.api import main as api_main
from app.routers.ui import vehicles as ui_vehicles
from app.security_manager import security_manager
from app.services import command_slots

PASSWORD = "CorrectHorse1!Battery"
VID = "CMDCAR"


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
    for model in (models_db.Vehicle, models_db.ApiKey, models_db.SecurityEvent, models_db.User,
                  models_db.BlockedIP, models_db.SecurityFailure):
        db.query(model).delete()
    db.commit()
    security_manager.blocked_ips.clear()
    security_manager.failed_attempts.clear()
    security_manager._blocked_usernames.clear()
    security_manager._username_failures.clear()
    command_slots._in_flight.clear()
    yield
    command_slots._in_flight.clear()


@pytest.fixture
def sessions():
    """The sessions the requests were given, to ask whether they still hold a connection."""
    return []


@pytest.fixture
def client(sessions):
    def _get_db():
        session = SessionLocal()
        sessions.append(session)
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _get_db
    yield TestClient(app, base_url="https://testserver")
    app.dependency_overrides.clear()


@pytest.fixture
def owner(db):
    user = models_db.User(username="alice", email="alice@example.com",
                          hashed_password=security.get_password_hash(PASSWORD), is_active=True, is_admin=False)
    db.add(user)
    db.commit()
    db.add(models_db.Vehicle(vehicle_id=VID, owner_id=user.id, protocol="v3", encrypted_server_password=b"x"))
    db.commit()
    return user


def _login(client):
    page = client.get("/login").text
    token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page).group(1)
    response = client.post("/login", data={"username": "alice", "password": PASSWORD, "csrf_token": token},
                           follow_redirects=False)
    assert response.status_code == 303
    return client.get("/profile/csrf-token").json()["csrf_token"]


def _recording_send(sessions, seen):
    async def send(vehicle, command, preference=None):
        # What the real one reads: all of it must work on the detached row.
        seen.append((vehicle.vehicle_id, vehicle.protocol, vehicle.last_seen_v3, vehicle.owner.username))
        seen.append([s.in_transaction() for s in sessions])
        seen.append(command_slots._in_flight[VID])
        return models_api.CommandResponse(vehicle_id=vehicle.vehicle_id, response_data="ok", success=True)
    return send


def _assert_released(seen):
    row, in_transaction, slots = seen
    assert row == (VID, "v3", None, "alice")
    assert in_transaction and not any(in_transaction), "a connection is held while waiting for the module"
    assert slots == 1
    assert not command_slots._in_flight, "the slot was not given back"


def test_the_api_route_returns_its_connection_before_it_waits(client, db, owner, sessions, monkeypatch):
    _, key = crud.apikey.create_api_key(db=db, user_id=owner.id, name="test")
    seen = []
    monkeypatch.setattr(api_main, "send_command_to_vehicle", _recording_send(sessions, seen))

    response = client.post(f"/api/v1/command/{VID}", headers={"X-API-Key": key},
                           json={"command_code_with_args": "stat"})

    assert response.status_code == 200 and response.json()["success"] is True
    _assert_released(seen)


def test_the_web_terminal_returns_its_connection_before_it_waits(client, owner, sessions, monkeypatch):
    csrf = _login(client)
    sessions.clear()
    seen = []
    monkeypatch.setattr(ui_vehicles, "send_command_to_vehicle", _recording_send(sessions, seen))

    response = client.post(f"/vehicle/{VID}/command-ajax", data={"command_str": "stat", "csrf_token": csrf})

    assert response.status_code == 200 and response.json()["csrf_token"]
    _assert_released(seen)


def test_the_api_refuses_a_command_past_the_limit(client, db, owner, monkeypatch):
    _, key = crud.apikey.create_api_key(db=db, user_id=owner.id, name="test")
    monkeypatch.setattr(api_main, "send_command_to_vehicle", lambda *a: pytest.fail("sent past the limit"))
    command_slots._in_flight[VID] = command_slots.MAX_COMMANDS_IN_FLIGHT

    response = client.post(f"/api/v1/command/{VID.lower()}", headers={"X-API-Key": key},
                           json={"command_code_with_args": "stat"})

    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    assert command_slots._in_flight[VID] == command_slots.MAX_COMMANDS_IN_FLIGHT


def test_the_web_terminal_gets_the_refusal_as_a_failed_command(client, owner, monkeypatch):
    """With the next CSRF token: without it the terminal is dead until a reload."""
    csrf = _login(client)
    monkeypatch.setattr(ui_vehicles, "send_command_to_vehicle", lambda *a: pytest.fail("sent past the limit"))
    command_slots._in_flight[VID] = command_slots.MAX_COMMANDS_IN_FLIGHT

    response = client.post(f"/vehicle/{VID}/command-ajax", data={"command_str": "stat", "csrf_token": csrf})

    body = response.json()
    assert response.status_code == 200 and body["success"] is False
    assert body["error_message"] and body["csrf_token"]


def test_slots_are_per_vehicle_and_survive_errors_and_cancellation():
    async def hold(vehicle_id, release):
        with command_slots.command_slot(vehicle_id):
            await release.wait()

    async def scenario():
        release = asyncio.Event()
        waiting = [asyncio.create_task(hold("car1", release)) for _ in range(command_slots.MAX_COMMANDS_IN_FLIGHT)]
        await asyncio.sleep(0)
        with pytest.raises(command_slots.TooManyCommands), command_slots.command_slot("CAR1"):
            pass
        with command_slots.command_slot("CAR2"):
            pass
        waiting[0].cancel()
        await asyncio.gather(waiting[0], return_exceptions=True)
        with pytest.raises(RuntimeError), command_slots.command_slot("CAR1"):
            raise RuntimeError
        release.set()
        await asyncio.gather(*waiting[1:])

    asyncio.run(scenario())
    assert not command_slots._in_flight


def test_a_drained_pool_fails_fast():
    """The callers include the event loop; see DB_POOL_TIMEOUT_SECONDS."""
    assert type(settings).model_fields["DB_POOL_TIMEOUT_SECONDS"].default <= 5
