"""An e-mail target receives nothing before its reader agreed (app/services/email_target_confirmation.py)."""

import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from app import crud, notifications, security
from app.database import Base, SessionLocal, engine, get_db
from app.main import app
from app.models import db as models_db
from app.notifications import dispatcher
from app.security_manager import security_manager
from app.services import email_target_confirmation

PASSWORD = "CorrectHorse1!Battery"
ADDRESS = "reader@example.com"
API = "/api/v1/vehicles/CAR1/push"


@pytest.fixture
def db():
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    for model in (models_db.PushSubscription, models_db.Vehicle, models_db.ApiKey, models_db.SecurityEvent,
                  models_db.User, models_db.BlockedIP, models_db.SecurityFailure):
        session.query(model).delete()
    session.commit()
    security_manager.blocked_ips.clear()
    security_manager.failed_attempts.clear()
    email_target_confirmation.reset_limits()
    yield session
    session.close()


@pytest.fixture
def client(db):
    def _get_db():
        session = SessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _get_db
    with_https = TestClient(app, base_url="https://testserver", follow_redirects=False)
    yield with_https
    app.dependency_overrides.clear()


@pytest.fixture
def mails(monkeypatch):
    sent = []
    monkeypatch.setattr(notifications, "send_email_target_confirmation",
                        lambda address, vehicle, link, days, locale: sent.append((address, link)) or True)
    return sent


@pytest.fixture
def car(db):
    owner = models_db.User(username="owner", email="owner@example.com", is_active=True,
                           hashed_password=security.get_password_hash(PASSWORD))
    db.add(owner)
    db.commit()
    vehicle = models_db.Vehicle(vehicle_id="CAR1", owner_id=owner.id, protocol="v3",
                                encrypted_server_password=b"x")
    db.add(vehicle)
    db.commit()
    return vehicle


@pytest.fixture
def auth(db, car):
    _, key = crud.apikey.create_api_key(db, car.owner_id, "test")
    return {"X-API-Key": key}


def _add(client, auth, address=ADDRESS):
    return client.post(f"{API}/email", json={"email": address}, headers=auth)


def _mail_targets(db, car):
    db.expire_all()
    return [t.endpoint for t in dispatcher.build_dispatch_plan(
        db, car, icon_title="t", message_plain="m", message_html=None, ntfy_priority=3,
        ntfy_tags=None, push_data_payload={}, badge_count=0) if t.channel == "Email"]


def _press(client, path):
    page = client.get(path)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    return client.post(path, data={"csrf_token": token})


def test_nothing_is_sent_until_the_button_is_pressed(client, db, car, auth, mails):
    created = _add(client, auth)
    assert created.status_code == 201 and created.json()["confirmed"] is False
    [(address, link)] = mails
    assert address == ADDRESS and _mail_targets(db, car) == []

    path = "/" + link.split("/", 3)[3]
    page = client.get(path)  # a mail scanner opens every link
    assert page.status_code == 200 and "CAR1" in page.text and ADDRESS in page.text
    assert _mail_targets(db, car) == []

    assert _press(client, path).status_code == 200
    assert _mail_targets(db, car) == [ADDRESS]
    assert client.get(f"{API}/subscriptions", headers=auth).json()["subscriptions"][0]["confirmed"] is True

    assert _add(client, auth).json()["confirmed"] is True  # again: no question, no mail
    assert len(mails) == 1


def test_the_button_needs_its_csrf_token(client, db, car, auth, mails):
    _add(client, auth)
    path = "/" + mails[0][1].split("/", 3)[3]
    client.post(path, data={"csrf_token": "wrong"})
    assert _mail_targets(db, car) == []


def test_a_link_ends_with_its_target(client, db, car, auth, mails, monkeypatch):
    target_id = _add(client, auth).json()["id"]
    path = "/" + mails[0][1].split("/", 3)[3]
    assert "CAR1" not in client.get(path[:-3] + "abc").text
    forged = email_target_confirmation.make_token(target_id, "other@example.com")
    assert "CAR1" not in client.get(f"/email-target/confirm/{forged}").text

    monkeypatch.setattr(email_target_confirmation, "VALID_DAYS", -1)
    assert "CAR1" not in client.get(path).text
    monkeypatch.undo()
    db.query(models_db.PushSubscription).delete()
    db.commit()
    page = client.get(path)
    assert page.status_code == 200 and "CAR1" not in page.text  # not a 404: nginx replaces those


def test_nobody_is_asked_over_and_over(client, db, car, auth, mails):
    assert [_add(client, auth).status_code for _ in range(4)] == [201, 201, 201, 429]
    more = [_add(client, auth, f"r{n}@example.com").status_code for n in range(10)]
    assert more.count(201) == 6 and len(mails) == 9  # the refused one counted for the account
    assert crud.push_subscription.find_email_target(db, car.id, "r9@example.com") is None


def test_unconfirmed_addresses_take_no_place_from_the_others(db, car):
    db.add(models_db.PushSubscription(vehicle_id_fk=car.id, device_id="old@example.com",
                                      push_type="email", endpoint="old@example.com"))
    db.commit()
    for n in range(dispatcher.MAX_RECIPIENTS_PER_NOTIFICATION + 5):
        crud.push_subscription.add_manual_email(db, car.id, f"r{n}@example.com")
    db.commit()
    assert _mail_targets(db, car) == ["old@example.com"]


def test_the_web_page_marks_it_and_sends_the_link_again(client, db, car, mails):
    form = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', form.text).group(1)
    assert client.post("/login", data={"username": "owner", "password": PASSWORD, "csrf_token": token}).status_code == 303

    def add():
        page = client.get("/vehicle/CAR1").text
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        return client.post("/vehicle/CAR1/push/add-email", data={"notification_email": ADDRESS, "csrf_token": token})

    assert "success_message=A+confirmation+mail" in add().headers["location"]
    assert "Not confirmed yet" in client.get("/vehicle/CAR1").text
    add()
    assert [a for a, _ in mails] == [ADDRESS] * 2
    add()
    assert "error_message=Too+many" in add().headers["location"]


def test_addresses_from_before_the_migration_stay_confirmed(tmp_path, monkeypatch):
    """And going back deletes the ones nobody agreed to: the older code would mail them."""
    import sqlite3
    from alembic import command
    from alembic.config import Config

    path = tmp_path / "old.db"
    config = Config("alembic.ini")
    monkeypatch.setattr("app.database.engine", create_engine(f"sqlite:///{path}"))  # what alembic/env.py uses
    command.upgrade(config, "1b2c3d4e5f6a")
    con = sqlite3.connect(path)
    con.execute("PRAGMA foreign_keys=OFF")

    def add(address, *extra):
        columns = "vehicle_id_fk, device_id, push_type, endpoint, created_at, updated_at"
        con.execute(f"INSERT INTO push_subscriptions ({columns}{', confirmed' if extra else ''}) "
                    f"VALUES (1, ?, 'email', ?, '2026-01-01', '2026-01-01'{', ?' if extra else ''})",
                    (address, address, *extra))
        con.commit()

    add("old@example.com")
    command.upgrade(config, "2c3d4e5f6a7b")
    assert con.execute("SELECT confirmed FROM push_subscriptions").fetchall() == [(1,)]
    add("new@example.com", 0)
    command.downgrade(config, "1b2c3d4e5f6a")
    assert con.execute("SELECT endpoint FROM push_subscriptions").fetchall() == [("old@example.com",)]
    con.close()
