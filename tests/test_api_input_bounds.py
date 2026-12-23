"""What a client may send that the database cannot store: U+0000, a number past the
column, `null` for a column that has none. SQLite stores some of it without a word, so the
refusal itself is pinned here.
"""

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app import crud, security
from app.database import Base, SessionLocal, engine, get_db
from app.main import app
from app.models import api as models_api
from app.models import db as models_db
from app.security_manager import security_manager

PASSWORD = "CorrectHorse1!Battery"
SERVER_PASSWORD = "a-long-server-password"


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

    def reset():
        security_manager.blocked_ips.clear()
        security_manager.failed_attempts.clear()
        security_manager._blocked_usernames.clear()
        security_manager._username_failures.clear()

    reset()
    yield
    reset()


@pytest.fixture
def client():
    def _get_db():
        session = SessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _get_db
    yield TestClient(app, raise_server_exceptions=False)
    app.dependency_overrides.clear()


def _account(db, username, *, admin=False):
    user = models_db.User(username=username, email=f"{username}@example.com",
                          hashed_password=security.get_password_hash(PASSWORD), is_active=True, is_admin=admin)
    db.add(user)
    db.commit()
    _, key = crud.apikey.create_api_key(db=db, user_id=user.id, name="test")
    return user, {"X-API-Key": key}


@pytest.fixture
def alice(db):
    return _account(db, "alice")


@pytest.fixture
def root(db):
    return _account(db, "root", admin=True)


@pytest.fixture
def vehicle(client, alice):
    """Created with exactly what OVMS Connect sends."""
    response = client.post("/api/v1/vehicles", headers=alice[1], json={
        "vehicle_id": "CAR1", "vehicle_name": "My Car", "server_password": SERVER_PASSWORD,
        "protocol": "v3", "notification_preference": "v3"})
    assert response.status_code == 201, response.text
    return response.json()


# --- vehicles -------------------------------------------------------------------------

@pytest.mark.parametrize("change", [
    {"protocol": "zz"}, {"protocol": "x" * 20}, {"notification_preference": "v3v3v3v3v3v3"},
    {"badge_count": 2**40}, {"badge_count": -5}, {"vehicle_name": "a\x00b"},
])
def test_a_value_the_vehicle_cannot_hold_is_refused(client, alice, vehicle, change):
    response = client.put(f"/api/v1/vehicles/{vehicle['id']}", headers=alice[1], json=change)
    assert response.status_code == 422
    with pytest.raises(ValidationError):
        models_api.VehicleCreate(vehicle_id="CAR2", server_password=SERVER_PASSWORD, **change)


@pytest.mark.parametrize("field", [
    "vehicle_id", "protocol", "server_password", "badge_count", "enable_trip_tracking", "enable_charge_logging", "enable_metric_history"])
def test_null_for_a_required_field_means_not_sent(client, alice, vehicle, field):
    response = client.put(f"/api/v1/vehicles/{vehicle['id']}", headers=alice[1],
                          json={field: None, "vehicle_name": "Renamed"})
    assert response.status_code == 200
    body = response.json()
    assert (body["vehicle_name"], body["protocol"], body["badge_count"]) == ("Renamed", "v3", 0)


def test_null_still_clears_what_can_be_empty(client, alice, vehicle):
    response = client.put(f"/api/v1/vehicles/{vehicle['id']}", headers=alice[1], json={"vehicle_name": None})
    assert response.status_code == 200 and response.json()["vehicle_name"] is None


def test_the_answer_can_be_sent_back(client, alice, vehicle):
    """A client that edits the object it was given must not fail on the server's own values."""
    listed = client.get("/api/v1/vehicles", headers=alice[1]).json()[0]
    response = client.put(f"/api/v1/vehicles/{vehicle['id']}", headers=alice[1],
                          json={**listed, "enable_metric_history": None, "enable_trip_tracking": True})
    assert response.status_code == 200 and response.json()["enable_trip_tracking"] is True


def test_the_protocol_is_stored_as_the_code_compares_it():
    assert models_api.VehicleUpdate(protocol=" V3 ").protocol == "v3"
    assert models_api.VehicleUpdate(notification_preference="").notification_preference is None


def test_a_vehicle_id_with_a_nul_is_nobodys(client, db, alice):
    assert crud.vehicle.get_vehicle_by_vehicle_id(db, "CAR1\x00") is None
    assert client.post("/api/v1/command/%00", headers=alice[1],
                       json={"command_code_with_args": "stat"}).status_code == 404


@pytest.mark.parametrize("query", ["type=x&page=10000000000000000000", "type=a%00b"])
def test_datalog_queries_are_bounded(client, alice, vehicle, query):
    path = next(p for p in app.openapi()["paths"] if "datalogs" in p and "records" in p)
    response = client.get(path.replace("{vehicle_module_id}", "CAR1") + f"?{query}", headers=alice[1])
    assert response.status_code == 422


@pytest.mark.parametrize("method,path", [
    ("get", "vehicles"), ("put", "vehicles"), ("delete", "vehicles"), ("delete", "apikeys")])
def test_a_row_id_past_the_column_is_refused(client, alice, method, path):
    kwargs = {"json": {}} if method == "put" else {}
    response = getattr(client, method)(f"/api/v1/{path}/{2**70}", headers=alice[1], **kwargs)
    assert response.status_code == 422


# --- accounts and keys ----------------------------------------------------------------

@pytest.mark.parametrize("field", ["is_active", "is_admin"])
def test_null_does_not_get_around_the_last_administrator(client, db, root, field):
    """NULL in the column is falsy but not False: it must not get past the last-admin check."""
    user, headers = root
    response = client.put(f"/api/v1/users/{user.id}", headers=headers, json={field: None})
    assert response.status_code == 200
    db.refresh(user)
    assert user.is_active is True and user.is_admin is True


@pytest.mark.parametrize("change", [{"full_name": "a\x00"}, {"timezone": "UTC\x00"}])
def test_an_account_text_with_a_nul_is_refused(client, root, change):
    user, headers = root
    assert client.put(f"/api/v1/users/{user.id}", headers=headers, json=change).status_code == 422


@pytest.mark.parametrize("query", ["limit=-1", "skip=-1", f"limit={2**70}"])
def test_the_user_list_is_bounded(client, root, query):
    assert client.get(f"/api/v1/users?{query}", headers=root[1]).status_code == 422
    assert client.get("/api/v1/users?skip=0&limit=5000", headers=root[1]).status_code == 200


@pytest.mark.parametrize("body", [
    {"name": "k", "expires_in_days": 10**10}, {"name": "k", "expires_in_days": 10**7}, {"name": "a\x00b"}])
def test_a_key_that_cannot_be_stored_is_refused(client, alice, body):
    assert client.post("/api/v1/apikeys", headers=alice[1], json=body).status_code == 422


def test_ordinary_keys_are_still_created(client, alice):
    for body in ({"name": "k1"}, {"name": "k2", "expires_in_days": None}, {"name": "k3", "expires_in_days": 3650}):
        assert client.post("/api/v1/apikeys", headers=alice[1], json=body).status_code == 201


def test_a_provisioning_profile_names_a_possible_vehicle():
    """The V2 login builds the vehicle from it, and failed only there."""
    fields = {"ap_key": "k" * 12, "target_server_password": SERVER_PASSWORD}
    assert models_api.AutoProvisionProfileCreate(target_vehicle_id="car-1", **fields).target_vehicle_id == "CAR-1"
    for bad in ("my car", "", "a\x00", 5):
        with pytest.raises(ValidationError):
            models_api.AutoProvisionProfileCreate(target_vehicle_id=bad, **fields)


# --- the login of a device ------------------------------------------------------------

def test_a_username_with_a_nul_is_an_ordinary_failed_login(client, db, monkeypatch):
    """A NUL in the name is an ordinary failed login: answered and counted."""
    checked = []
    original = security.verify_password_for_user
    monkeypatch.setattr(security, "verify_password_for_user",
                        lambda user, password: checked.append(user) or original(user, password))
    looked_up = []
    lookup = crud.user.get_user_by_username
    monkeypatch.setattr(crud.user, "get_user_by_username",
                        lambda session, username: looked_up.append(username) or lookup(session, username=username))
    body = {"username": "ali\x00ce", "password": "x", "device_name": "phone"}

    codes = [client.post("/api/v1/auth/device-token", json=body).status_code for _ in range(7)]

    assert codes[:4] == [401] * 4 and set(codes[4:]) <= {401, 403, 429} and codes[-1] != 401
    assert checked[0] is None, "answered without spending the time of a password check"
    assert all("\x00" not in name for name in looked_up)
    assert db.query(models_db.SecurityFailure).filter_by(auth_type="login").count() >= 4


# --- the own password over the API ----------------------------------------------------

def _change(client, headers, current):
    return client.put("/api/v1/users/me/password", headers=headers,
                      json={"current_password": current, "new_password": "An0ther!Str0ngPass"})


def test_the_current_password_cannot_be_guessed_with_an_api_key(client, db, alice):
    user, headers = alice
    codes = [_change(client, headers, f"wrong{i}").status_code for i in range(12)]
    assert codes[0] == 400
    assert codes[-1] != 400, "every guess is answered"
    assert codes.count(400) <= 5
    assert _change(client, headers, PASSWORD).status_code != 204
    assert db.query(models_db.SecurityFailure).filter_by(username="alice", auth_type="login").count() >= 4


def test_a_blocked_account_is_told_to_wait(client, alice, monkeypatch):
    monkeypatch.setattr(security_manager, "is_username_blocked", lambda username: username == "alice")
    assert _change(client, alice[1], PASSWORD).status_code == 429


def test_the_right_password_still_changes_it(client, alice):
    assert _change(client, alice[1], "one typo").status_code == 400
    assert _change(client, alice[1], PASSWORD).status_code == 204


# --- what a failed statement tells the log --------------------------------------------

def test_a_failed_statement_does_not_carry_its_values(db, alice):
    db.add(models_db.User(username="alice", email="hunter2@example.com", hashed_password="hunter2"))
    with pytest.raises(Exception) as error:
        db.commit()
    db.rollback()
    assert "hunter2" not in str(error.value)


def test_api_key_lookups_do_not_take_the_threads_of_the_requests(monkeypatch):
    """Lookups waiting for a database connection leave the shared threadpool free."""
    import asyncio
    import threading
    from app import dependencies
    from fastapi.concurrency import run_in_threadpool

    release = threading.Event()
    monkeypatch.setattr(dependencies, "_user_from_api_key", lambda *a: release.wait(10))

    async def main():
        lookups = [asyncio.create_task(dependencies.get_user_from_api_key("key", "10.0.0.1", None)) for _ in range(60)]
        await asyncio.sleep(0.1)
        try:
            return await asyncio.wait_for(run_in_threadpool(lambda: "ran"), 3)
        finally:
            release.set()
            await asyncio.gather(*lookups)

    assert asyncio.run(main()) == "ran"
