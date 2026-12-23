"""The daily lifecycle pass deletes nothing nobody was warned about, or that came back.
"""

import asyncio
import datetime

import pytest

from app import crud, lifespan, notifications
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.models import db as models_db


def _days_ago(days):
    return datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)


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
    for model in (models_db.Vehicle, models_db.SecurityEvent, models_db.User):
        db.query(model).delete()
    db.commit()
    yield


@pytest.fixture(autouse=True)
def mail(monkeypatch):
    """A configured mail server that accepts; `accept` can be switched off."""
    class Mail:
        accept = True
        sent = []

    Mail.sent = []
    monkeypatch.setattr(settings, "EMAIL_HOST", "mail.example.com")
    monkeypatch.setattr(settings, "EMAIL_SENDER", "ovms@example.com")

    def sender(name):
        def send(*args, **kwargs):
            if Mail.accept:
                Mail.sent.append((name, args[0]))
            return Mail.accept
        return send

    for name in ("send_unused_vehicle_warning_email", "send_vehicle_auto_deleted_email",
                 "send_account_deletion_warning_email", "send_lifecycle_admin_notification"):
        monkeypatch.setattr(notifications, name, sender(name))
    return Mail


@pytest.fixture(autouse=True)
def karto(monkeypatch):
    """Karto's deletion; `during` runs while it is waited for."""
    class Karto:
        deleted = []
        during = staticmethod(lambda vehicle_id: None)

    Karto.deleted = []

    async def delete(db, vehicle_id, actor):
        Karto.deleted.append(vehicle_id)
        Karto.during(vehicle_id)

    monkeypatch.setattr(lifespan, "trigger_karto_vehicle_deletion", delete)
    return Karto


def _make_user(db, username, *, active=True, created=400, warned=None):
    user = models_db.User(username=username, email=f"{username}@example.com", hashed_password="x",
                          is_active=active, is_admin=False, created_at=_days_ago(created),
                          account_deletion_reminder_sent_at=_days_ago(warned) if warned else None)
    db.add(user)
    db.commit()
    return user


def _make_vehicle(db, owner, vehicle_id, *, seen=400, warned=None):
    db.add(models_db.Vehicle(vehicle_id=vehicle_id, owner_id=owner.id, protocol="both", encrypted_server_password=b"x",
                             last_seen_v3=_days_ago(seen),
                             unused_reminder_sent_at=_days_ago(warned) if warned else None))
    db.commit()


def _run():
    session = SessionLocal()
    try:
        asyncio.run(lifespan._run_lifecycle_pass(session))
    finally:
        session.close()


def _marks(db):
    db.rollback()
    return {v.vehicle_id: v.unused_reminder_sent_at is not None for v in db.query(models_db.Vehicle)}


def _account_marks(db):
    db.rollback()
    return {u.username: u.account_deletion_reminder_sent_at is not None for u in db.query(models_db.User)}


# --- the warning is what starts the seven days ----------------------------------------

def test_an_accepted_warning_marks(db, mail):
    _make_vehicle(db, _make_user(db, "alice"), "OLD")
    _make_user(db, "lonely")
    _run()
    assert _marks(db) == {"OLD": True}
    assert _account_marks(db) == {"alice": False, "lonely": True}
    assert ("send_unused_vehicle_warning_email", "OLD") in mail.sent
    assert ("send_account_deletion_warning_email", "lonely@example.com") in mail.sent


def test_a_warning_the_mail_queue_refused_marks_nothing(db, mail):
    _make_vehicle(db, _make_user(db, "alice"), "OLD")
    _make_user(db, "lonely")
    mail.accept = False
    _run()
    assert _marks(db) == {"OLD": False}
    assert _account_marks(db) == {"alice": False, "lonely": False}


@pytest.mark.parametrize("missing", ["EMAIL_HOST", "EMAIL_SENDER"])
def test_without_a_mail_server_nothing_is_marked_or_deleted(db, monkeypatch, karto, missing):
    """Marks set without a warning are taken back, or they would delete on the first run."""
    monkeypatch.setattr(settings, missing, None)
    alice = _make_user(db, "alice")
    _make_vehicle(db, alice, "OLD")
    _make_vehicle(db, alice, "MARKED", warned=30)
    _make_user(db, "lonely", warned=30)
    _run()
    assert _marks(db) == {"OLD": False, "MARKED": False}
    assert _account_marks(db) == {"alice": False, "lonely": False}
    assert karto.deleted == []


# --- what is due is deleted, what came back is not ------------------------------------

def test_a_warned_vehicle_and_account_are_deleted_after_seven_days(db, karto):
    alice = _make_user(db, "alice")
    _make_vehicle(db, alice, "DUE", warned=8)
    _make_vehicle(db, alice, "EARLY", warned=6)
    _make_user(db, "lonely", warned=8)
    _run()
    assert _marks(db) == {"EARLY": True}
    assert set(_account_marks(db)) == {"alice"}
    assert karto.deleted == ["DUE"]


def test_a_vehicle_that_comes_back_while_karto_is_asked_is_kept(db, karto):
    _make_vehicle(db, _make_user(db, "alice"), "BACK", warned=8)

    def come_back(vehicle_id):
        with SessionLocal() as other:
            crud.vehicle.update_vehicle_last_seen_v3(other, vehicle_id, _days_ago(0))

    karto.during = come_back
    _run()
    assert _marks(db) == {"BACK": False}


def test_a_later_vehicle_that_came_back_meanwhile_is_not_even_sent_to_karto(db, karto):
    alice = _make_user(db, "alice")
    _make_vehicle(db, alice, "FIRST", warned=8)
    _make_vehicle(db, alice, "SECOND", warned=8)

    def second_returns(vehicle_id):
        with SessionLocal() as other:
            for name in {"FIRST", "SECOND"} - {vehicle_id}:
                crud.vehicle.update_vehicle_last_seen_v3(other, name, _days_ago(0))

    karto.during = second_returns
    _run()
    assert len(karto.deleted) == 1
    assert len(_marks(db)) == 1


def test_a_connected_car_is_not_deleted(db, karto, monkeypatch):
    _make_vehicle(db, _make_user(db, "alice"), "HERE", warned=8)
    monkeypatch.setattr(lifespan.connection_manager, "get_car_connection", lambda vehicle_id: object())
    _run()
    assert _marks(db) == {"HERE": True}
    assert karto.deleted == []


def test_a_failure_does_not_stop_the_rest_of_the_pass(db, karto, monkeypatch):
    alice = _make_user(db, "alice")
    _make_vehicle(db, alice, "FAILS", warned=8)
    _make_vehicle(db, alice, "GOES", warned=8)
    original = crud.vehicle.delete_vehicle

    def delete(session, vehicle_db_id):
        if session.get(models_db.Vehicle, vehicle_db_id).vehicle_id == "FAILS":
            session.add(models_db.Vehicle(vehicle_id="GOES", owner_id=1, encrypted_server_password=b"x"))
            session.flush()  # unique violation: the session needs a rollback after it
        return original(session, vehicle_db_id)

    monkeypatch.setattr(crud.vehicle, "delete_vehicle", delete)
    _run()
    assert _marks(db) == {"FAILS": True}


# --- a deactivated account ------------------------------------------------------------

def test_a_deactivated_account_is_not_deleted_and_starts_over(db):
    """A deactivated account cannot log in, which is the only answer to the warning."""
    _make_user(db, "parked", active=False, warned=30)
    assert crud.user.get_users_to_auto_delete(db) == []
    _run()
    assert _account_marks(db) == {"parked": False}
