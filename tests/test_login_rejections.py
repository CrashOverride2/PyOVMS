"""The owner is mailed when their vehicle keeps being refused (app/services/login_rejections.py)."""

import asyncio
import datetime
import os

import pytest

from app import crud, notifications
from app.database import Base, SessionLocal, engine
from app.models import db as models_db
from app.services import login_rejections, vehicle_state
from app.services.login_rejections import LogFollower, LoginRejectionWatch
from app.utils.crypto import encrypt_data

START = datetime.datetime(2026, 12, 22, 12, 0, tzinfo=datetime.timezone.utc)
# As FlashMQ 1.27.4 writes it.
LINE = ("[2026-12-22 11:51:01.799] [NOTICE] [FlashMQ T 3] Removing client '[ClientID='{client}', "
        "username='{user}', fd=94, keepalive=1740s, transport='TCP/SSL (TLSv1.2)', "
        "address='192.0.2.7', prot=3.1.1, clean=0]'. Reason(s): {reason}")


class Clock:
    now = START

    def forward(self, **delta):
        self.now += datetime.timedelta(**delta)


@pytest.fixture
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(login_rejections, "_now", lambda: clock.now)
    return clock


@pytest.fixture
def mails(monkeypatch):
    sent = []
    monkeypatch.setattr(notifications, "send_vehicle_login_rejected_email",
                        lambda **kwargs: sent.append(kwargs) or True)
    return sent


@pytest.fixture
def db():
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    for model in (models_db.SecurityEvent, models_db.PushSubscription, models_db.Vehicle, models_db.User):
        session.query(model).delete()
    session.commit()
    yield session
    session.close()


@pytest.fixture
def car(db):
    owner = models_db.User(username="owner", email="owner@example.com", hashed_password="x", is_active=True)
    db.add(owner)
    db.commit()
    vehicle = models_db.Vehicle(vehicle_id="CAR1", owner_id=owner.id, protocol="v3",
                                encrypted_server_password=encrypt_data("secret"))
    db.add(vehicle)
    db.commit()
    return vehicle


@pytest.fixture
def watch():
    return LoginRejectionWatch()


def refuse(watch, clock, times=10, protocol="mqtt", user="CAR1", client="car1", minutes=5):
    for _ in range(times):
        if protocol == "v2":
            watch.record("v2", user, "192.0.2.7")
        else:
            watch.read_broker_log([_line(client, user)])
        clock.forward(minutes=minutes)


def _line(client, user, reason="Access denied"):
    return LINE.replace("{client}", client).replace("{user}", user).replace("{reason}", reason)


def test_a_vehicle_refused_for_long_enough_is_mailed_once(db, car, watch, clock, mails):
    refuse(watch, clock)
    assert watch.check() == 1
    assert mails[0]["owner_email"] == "owner@example.com"
    assert (mails[0]["count"], mails[0]["address"], mails[0]["reason"]) == (10, "192.0.2.7", "password")
    event = db.query(models_db.SecurityEvent).one()
    assert event.event_type == "vehicle_login_rejected" and event.username == "owner"

    for _ in range(29):  # it goes on for a month, across restarts of the server
        refuse(LoginRejectionWatch(), clock, times=1)
        again = LoginRejectionWatch()
        refuse(again, clock)
        clock.forward(hours=22)
        assert again.check() == 0
    clock.forward(days=3)
    refuse(watch, clock)
    assert watch.check() == 1


@pytest.mark.parametrize("times, minutes", [(4, 30), (50, 0.1)])
def test_a_few_or_a_short_burst_are_not_an_outage(car, watch, clock, mails, times, minutes):
    refuse(watch, clock, times=times, minutes=minutes)
    assert watch.check() == 0 and not mails


def test_a_vehicle_that_gets_in_meanwhile_is_not_the_one_refused(db, car, watch, clock, mails):
    clock.forward(minutes=10)
    seen = clock.now
    clock.now = START
    refuse(watch, clock)
    crud.vehicle.update_vehicle_last_seen_v3(db, "CAR1", seen)
    assert watch.check() == 0 and not mails


def test_a_new_outage_after_a_good_login_is_told_again(db, car, watch, clock, mails):
    refuse(watch, clock)
    assert watch.check() == 1
    clock.forward(hours=30)
    crud.vehicle.update_vehicle_last_seen_v3(db, "CAR1", clock.now)
    clock.forward(hours=1)
    refuse(watch, clock)
    assert watch.check() == 0  # a gap in reception, as far as anyone can tell
    clock.forward(days=6)
    crud.vehicle.update_vehicle_last_seen_v3(db, "CAR1", clock.now)
    clock.forward(hours=1)
    refuse(watch, clock)
    assert watch.check() == 1


def test_a_vehicle_heard_on_the_other_protocol_has_no_outage(db, car, watch, clock, mails):
    crud.vehicle.update_vehicle_last_seen_v3(db, "CAR1", START + datetime.timedelta(minutes=20))
    refuse(watch, clock, protocol="v2")
    assert watch.check() == 0 and not mails


def test_one_owner_and_one_address_get_a_few_a_day(db, car, watch, clock, mails):
    for n in range(8):
        db.add(models_db.Vehicle(vehicle_id=f"V{n}", owner_id=car.owner_id, protocol="v3",
                                 encrypted_server_password=b"x"))
        db.commit()
        refuse(watch, clock, user=f"V{n}", client="x")
    assert watch.check() == login_rejections.MAX_MAILS_PER_DAY
    assert "owner_display_name" not in mails[0] and mails[0]["username"] == "owner"


def test_a_failing_write_does_not_mail_again_and_again(db, car, watch, clock, mails, monkeypatch):
    refuse(watch, clock)
    from sqlalchemy.exc import OperationalError
    from sqlalchemy.orm import Session
    with monkeypatch.context() as m:
        m.setattr(Session, "commit", lambda self: (_ for _ in ()).throw(OperationalError("x", {}, Exception("disk full"))))
        assert [watch.check() for _ in range(8)] == [0] * 8 and not mails
    assert watch.check() == 1 and len(mails) == 1


@pytest.mark.parametrize("user, protocol, reason", [
    ("somebody", "v3", "username"), ("car1", "v3", "username"), ("CAR1", "v2", "v2_only")])
def test_the_likely_cause_is_named(db, car, watch, clock, mails, user, protocol, reason):
    car.protocol = protocol
    db.commit()
    refuse(watch, clock, user=user)
    assert watch.check() == 1 and mails[0]["reason"] == reason


def test_unknown_names_and_deactivated_owners_get_nothing(db, car, watch, clock, mails):
    refuse(watch, clock, user="NOBODY", client="nobody")
    assert watch.check() == 0
    car.owner.is_active = False
    db.commit()
    refuse(watch, clock)
    assert watch.check() == 0 and not mails


def test_a_mail_that_was_not_accepted_does_not_count_as_told(db, car, watch, clock, monkeypatch):
    monkeypatch.setattr(notifications, "send_vehicle_login_rejected_email", lambda **kwargs: False)
    refuse(watch, clock)
    assert watch.check() == 0
    db.refresh(car)
    assert car.login_rejected_mail_at is None


def test_a_new_password_starts_a_new_count(car, clock, mails, monkeypatch):
    monkeypatch.setattr(login_rejections, "login_rejection_watch", watch := LoginRejectionWatch())
    refuse(watch, clock)
    vehicle_state.disconnect_v2("CAR1", reason="server password changed")
    assert watch.check() == 0
    refuse(watch, clock)
    vehicle_state.forget("CAR1")
    assert watch.check() == 0 and not mails


def test_names_a_stranger_chooses_are_not_kept(car, watch):
    watch.read_broker_log([_line(f"c{n}", f"X{n}") for n in range(1200)] + [_line("y" * 5000, "z" * 5000), _line("a\0b", "\0")])
    assert watch._refused == {}


def test_only_refused_logins_are_read_from_the_broker_log(db, car, watch):
    db.add(models_db.Vehicle(vehicle_id="CAR2", owner_id=car.owner_id, protocol="v3", encrypted_server_password=b"x"))
    db.commit()
    watch.read_broker_log([
        _line("car1", "CAR1"),
        _line("car1", "CAR1", "Keep-alive expired: authenticated=1"),
        "[2026-12-22 11:51:01.799] [NOTICE] [FlashMQ T 3] User 'CAR1' access denied",
        _line("x', username='CAR2', fd=1, transport='a', address='1.1.1.1", "Y"),
    ])
    assert list(watch._refused) == [("mqtt", "CAR1")]
    entry = watch._refused["mqtt", "CAR1"]
    assert (entry.count, entry.address, entry.wrong_username) == (1, "192.0.2.7", False)


@pytest.mark.parametrize("kind, counted", [("C", 1), ("A", 0)])
def test_v2_counts_the_car_and_not_a_phone(car, kind, counted, monkeypatch):
    from app.protocols.v2 import auth

    monkeypatch.setattr(auth, "login_rejection_watch", watch := LoginRejectionWatch())
    closed = []

    class Conn:
        addr, addr_str, client_type, vehicle_id = ("192.0.2.9", 1), "192.0.2.9:1", None, None

        async def close(self):
            closed.append(True)

    asyncio.run(auth.handle_authentication(Conn(), f"MP-{kind} 0 token {'A' * 24} CAR1"))
    assert closed and len(watch._refused) == counted


def test_the_log_is_followed_across_both_kinds_of_rotation(tmp_path):
    log = tmp_path / "flashmq.log"
    log.write_text("before the start\n")
    follower = LogFollower(str(log))
    assert follower.new_lines() == []

    def append(text):
        with open(log, "a") as f:
            f.write(text)

    append("one\ntw")
    assert follower.new_lines() == ["one", ""]
    append("o\n")
    assert follower.new_lines() == ["two", ""]
    os.truncate(log, 0)  # copytruncate
    append("three\n")
    assert follower.new_lines() == ["three", ""]
    os.rename(log, tmp_path / "flashmq.log.1")
    assert follower.new_lines() == []
    log.write_text("a line longer than all before it together\n")
    assert follower.new_lines()[0].startswith("a line longer")
