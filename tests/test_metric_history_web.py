"""The metric history opt-in in the vehicle edit form: an edit without the field (box
hidden while the server records nothing) keeps the opt-in."""

import re

import pytest
from fastapi.testclient import TestClient

from app import security
from app.config import settings
from app.database import Base, SessionLocal, engine, get_db
from app.main import app
from app.models import db as models_db
from app.security_manager import security_manager

PASSWORD = "CorrectHorse1!Battery"
VID = "HISTEDIT"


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
    db.query(models_db.PushSubscription).delete()
    db.query(models_db.Vehicle).delete()
    db.query(models_db.ApiKey).delete()
    db.query(models_db.SecurityEvent).delete()
    db.query(models_db.User).delete()
    db.query(models_db.BlockedIP).delete()
    db.query(models_db.SecurityFailure).delete()
    db.commit()
    security_manager.blocked_ips.clear()
    security_manager.failed_attempts.clear()
    security_manager._blocked_usernames.clear()
    security_manager._username_failures.clear()
    yield


@pytest.fixture
def client():
    def _get_db():
        session = SessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _get_db
    yield TestClient(app, base_url="https://testserver")
    app.dependency_overrides.clear()


def _setup(db):
    user = models_db.User(
        username="alice", email="alice@example.com",
        hashed_password=security.get_password_hash(PASSWORD),
        is_active=True, is_admin=False, is_totp_enabled=False,
    )
    db.add(user)
    db.commit()
    vehicle = models_db.Vehicle(vehicle_id=VID, owner_id=user.id, protocol="v3",
                                encrypted_server_password=b"x", enable_metric_history=True)
    db.add(vehicle)
    db.commit()
    db.refresh(vehicle)
    return vehicle


def _login(client):
    page = client.get("/login")
    token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page.text) or \
        re.search(r'value="([^"]+)"[^>]*name="csrf_token"', page.text)
    response = client.post("/login", data={"username": "alice", "password": PASSWORD,
                                           "csrf_token": token.group(1)}, follow_redirects=False)
    assert response.status_code in (302, 303, 307), response.text


def _edit(client, vehicle, **fields):
    csrf = client.get("/csrf-token/refresh").json()["csrf_token"]
    data = {"vehicle_id": VID, "protocol": "v3", "csrf_token": csrf, **fields}
    response = client.post(f"/vehicle/{vehicle.id}/edit", data=data, follow_redirects=False)
    assert response.status_code == 303
    assert "error_message" not in response.headers["location"], response.headers["location"]


def _opted_in(db, vehicle):
    db.expire_all()
    return db.get(models_db.Vehicle, vehicle.id).enable_metric_history


def test_an_edit_without_the_field_keeps_the_opt_in_while_the_server_records_nothing(client, db, monkeypatch):
    monkeypatch.setattr(settings, "METRIC_HISTORY_ENABLED", False)
    vehicle = _setup(db)
    _login(client)
    assert 'name="enable_metric_history"' not in client.get(f"/vehicle/{vehicle.id}/edit").text
    _edit(client, vehicle)
    assert _opted_in(db, vehicle) is True


def test_an_unticked_box_switches_it_off_while_the_server_records(client, db, monkeypatch):
    monkeypatch.setattr(settings, "METRIC_HISTORY_ENABLED", True)
    vehicle = _setup(db)
    _login(client)
    _edit(client, vehicle)
    assert _opted_in(db, vehicle) is False
    _edit(client, vehicle, enable_metric_history="true")
    assert _opted_in(db, vehicle) is True
