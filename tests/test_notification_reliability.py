"""Notifications that must not get lost, sent to the wrong place, or written into the log.
Runs offline, against a temporary SQLite file and sockets on loopback.
"""

import datetime
import logging
import socket
import smtplib
import threading
import time
import types

import pytest
import requests
from firebase_admin import _utils as firebase_utils
from firebase_admin import exceptions as firebase_exceptions
from firebase_admin import messaging
from google.auth import exceptions as google_auth_exceptions
from sqlalchemy.exc import OperationalError

from app import crud
from app import mqtt_notification_subscriber as subscriber_module
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.models import db as models_db
from app.notifications import outbound, dispatcher
from app.notifications.channels import fcm as fcm_channel
from app.notifications.channels import ntfy as ntfy_channel
from app.notifications.channels import unified_push as up_channel
from app.notifications.errors import InvalidPushTargetError, OutboundTransportError
from app.notifications.fanout import LanePool
from app.notifications.retry import is_transient
from app.services.charge_logger import models as _charge_models  # noqa: F401 - Vehicle's relationships
from app.utils import data_record_blocklist, db_errors, mqtt_topic_auth

DATABASE_AWAY = OperationalError("SELECT 1", {}, Exception("connection refused"))


@pytest.fixture(scope="module", autouse=True)
def _schema():
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture
def db():
    """The file is shared with the other modules: rows are removed, tables are not."""
    session = SessionLocal()

    def clear():
        session.rollback()
        for model in (models_db.HistoricalData, models_db.PushSubscription, models_db.Vehicle, models_db.User):
            session.query(model).delete()
        session.commit()

    clear()
    yield session
    clear()
    session.close()


@pytest.fixture
def car(db):
    owner = models_db.User(username="owner", email="owner@example.com", hashed_password="x", is_active=True)
    db.add(owner)
    db.commit()
    vehicle = models_db.Vehicle(
        vehicle_id="CAR1", vehicle_name="CAR1", owner_id=owner.id, protocol="v3",
        encrypted_server_password=b"x",
    )
    db.add(vehicle)
    db.commit()
    return vehicle


@pytest.fixture(autouse=True)
def _clean_state(monkeypatch):
    dispatcher.rate_limiter.reset()
    mqtt_topic_auth.clear_cache()
    monkeypatch.setattr(db_errors, "_logged_at", {})
    monkeypatch.setattr(data_record_blocklist, "_cache", (time.time(), set()))
    yield
    dispatcher.rate_limiter.reset()
    mqtt_topic_auth.clear_cache()


@pytest.fixture
def dispatched(monkeypatch):
    """The real dispatcher on the real database, with recorders at its edges."""
    env = types.SimpleNamespace(scheduled=[], toasts=[], sent=[])
    monkeypatch.setattr(dispatcher, "_get_pool", lambda: None)
    monkeypatch.setattr(dispatcher._retry_scheduler, "schedule",
                        lambda delay, fn: env.scheduled.append((delay, fn)) or True)
    monkeypatch.setattr(dispatcher, "notify_owner_browser",
                        lambda owner_id, **kw: env.toasts.append(kw) or True)
    monkeypatch.setattr(dispatcher, "send_ntfy_notification",
                        lambda **kw: env.sent.append(kw["message"]) or True)
    return env


def _notify(text="Alarm!", source="v3"):
    return dispatcher.dispatch_notification_to_vehicle("CAR1", "Alarm", text, source_protocol=source)


# ---------------------------------------------------------------------------
# one owner cannot take the fan-out from the others
# ---------------------------------------------------------------------------

def test_an_owner_whose_hosts_do_not_answer_holds_only_a_share():
    pool = LanePool(workers=4, per_lane=2)
    release, healthy = threading.Event(), threading.Event()
    done = []
    for n in range(20):
        assert pool.submit("slow", lambda n=n: (release.wait(10), done.append(n)))
    assert pool.submit("healthy", healthy.set)
    assert healthy.wait(3), "the healthy owner waited behind the slow one"
    assert pool.stats()["active"] <= 3 and pool.stats()["waiting"] == 18

    release.set()
    assert pool.shutdown() == 0, "accepted work was dropped although there was time for it"
    assert sorted(done) == list(range(20))


def test_a_lane_is_bounded_and_a_closed_pool_refuses():
    pool = LanePool(workers=2, per_lane=1, max_waiting=2)
    release = threading.Event()
    accepted = [pool.submit("a", lambda: release.wait(10)) for _ in range(5)]
    assert accepted == [True, True, True, False, False]
    release.set()
    pool.shutdown()
    assert pool.submit("a", lambda: None) is False


def test_shutdown_gives_up_on_what_still_waits():
    pool = LanePool(workers=1, per_lane=1)
    release = threading.Event()
    ran = []
    pool.submit("a", lambda: release.wait(10))
    pool.submit("a", lambda: ran.append(1))
    threading.Timer(0.4, release.set).start()
    assert pool.shutdown(drain_timeout=0.1) == 1
    assert ran == []


def test_shutdown_gives_up_on_what_has_no_thread_yet():
    """Handed to the executor is not running: these took the shutdown past its limit."""
    pool = LanePool(workers=1, per_lane=1)
    release = threading.Event()
    ran = []
    pool.submit("a", lambda: release.wait(10))
    for lane in "bcd":
        pool.submit(lane, lambda: ran.append(1))
    threading.Timer(0.4, release.set).start()
    assert pool.shutdown(drain_timeout=0.1) == 3
    assert ran == []


def test_dead_ntfy_hosts_do_not_hold_the_owners_phone_back(db, car, monkeypatch):
    for n in range(6):
        crud.push_subscription.add_manual_ntfy(db, car.id, f"topic{n}")
    db.add(models_db.PushSubscription(vehicle_id_fk=car.id, device_id="phone", push_type="fcm", endpoint="token"))
    db.commit()
    pool = LanePool(workers=8, per_lane=2)
    release, phone = threading.Event(), threading.Event()
    monkeypatch.setattr(dispatcher, "_get_pool", lambda: pool)
    monkeypatch.setattr(dispatcher, "notify_owner_browser", lambda *a, **kw: True)
    monkeypatch.setattr(dispatcher, "send_ntfy_notification", lambda **kw: release.wait(10))
    monkeypatch.setattr(dispatcher, "send_fcm_notification", lambda **kw: phone.set() or True)
    assert _notify() is True
    try:
        assert phone.wait(3), "the phone push waited behind the dead ntfy hosts"
    finally:
        release.set()
        pool.shutdown()


def test_a_job_that_raises_frees_its_place():
    pool = LanePool(workers=1, per_lane=1)
    ran = threading.Event()

    def boom():
        raise RuntimeError("bug")

    pool.submit("a", boom)
    pool.submit("a", ran.set)
    assert ran.wait(3)
    pool.shutdown()


def test_the_dispatch_does_not_wait_for_a_slow_host(db, car, monkeypatch):
    """The caller is one of eight workers behind the MQTT thread."""
    crud.push_subscription.add_manual_ntfy(db, car.id, "topic")
    db.commit()
    pool = LanePool(workers=2, per_lane=2)
    release = threading.Event()
    monkeypatch.setattr(dispatcher, "_get_pool", lambda: pool)
    monkeypatch.setattr(dispatcher, "notify_owner_browser", lambda *a, **kw: True)
    monkeypatch.setattr(dispatcher, "send_ntfy_notification", lambda **kw: release.wait(10))
    started = time.monotonic()
    assert _notify() is True
    assert time.monotonic() - started < 3
    release.set()
    pool.shutdown()


# ---------------------------------------------------------------------------
# the database is away
# ---------------------------------------------------------------------------

def test_a_notification_waits_for_the_database(db, car, dispatched, monkeypatch):
    """The car says it once, so it is kept until the database is back."""
    crud.push_subscription.add_manual_ntfy(db, car.id, "topic")
    db.commit()
    lookup = crud.vehicle.get_vehicle_by_vehicle_id
    away = [True]

    def flaky(session, vehicle_id):
        if away[0]:
            raise DATABASE_AWAY
        return lookup(session, vehicle_id)

    monkeypatch.setattr(crud.vehicle, "get_vehicle_by_vehicle_id", flaky)
    acquired = []
    acquire = dispatcher.rate_limiter.acquire
    monkeypatch.setattr(dispatcher.rate_limiter, "acquire", lambda key: acquired.append(key) or acquire(key))

    assert _notify() is True
    (_delay, again), = dispatched.scheduled
    again()   # still away
    assert dispatched.toasts == [] and dispatched.sent == []

    away[0] = False
    dispatched.scheduled[1][1]()
    assert dispatched.sent == ["Alarm!"]
    assert [toast["body"] for toast in dispatched.toasts] == ["Alarm!"]
    assert len(dispatched.scheduled) == 2
    assert len(acquired) == 1, "the retry was charged to the rate limit again"


def test_the_wait_for_the_database_ends_and_says_so(db, car, dispatched, monkeypatch, caplog):
    def away(session, vehicle_id):
        raise DATABASE_AWAY

    monkeypatch.setattr(crud.vehicle, "get_vehicle_by_vehicle_id", away)
    _notify()
    for n in range(20):
        if n >= len(dispatched.scheduled):
            break
        dispatched.scheduled[n][1]()
    assert len(dispatched.scheduled) == 5
    assert sum(delay for delay, _ in dispatched.scheduled) > 500
    assert "lost: the database was unreachable" in caplog.text


def test_any_other_error_is_not_repeated(db, car, dispatched, monkeypatch):
    def broken(session, vehicle_id):
        raise ValueError("bug")

    monkeypatch.setattr(crud.vehicle, "get_vehicle_by_vehicle_id", broken)
    assert _notify() is True
    assert dispatched.scheduled == []


@pytest.fixture
def subscriber(monkeypatch):
    sub = subscriber_module.MqttNotificationSubscriber()
    monkeypatch.setattr(subscriber_module, "DATABASE_RETRY_DELAYS_SECONDS", (0.05, 0.05, 0.05))
    yield sub
    sub.disconnect()


def _receive(sub, topic, payload):
    sub._on_message(None, None, types.SimpleNamespace(topic=topic, payload=payload, retain=False))


def _until(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return False


RECORD = "ovms/owner/CAR1/notify/data/log/trip/1/-60"


def _rows(db):
    db.expire_all()
    return db.query(models_db.HistoricalData).order_by(models_db.HistoricalData.id).all()


def test_a_history_record_waits_for_the_database(db, car, subscriber, monkeypatch):
    """QoS 2: the broker has our acknowledgement and never sends it again."""
    save = crud.historical_data.save_historical_data
    failures = [DATABASE_AWAY, DATABASE_AWAY]

    def flaky(*args, **kwargs):
        if failures:
            raise failures.pop()
        return save(*args, **kwargs)

    monkeypatch.setattr(crud.historical_data, "save_historical_data", flaky)
    _receive(subscriber, RECORD, b"*-LOG-Trip,1,86400,first")
    _receive(subscriber, RECORD, b"*-LOG-Trip,1,86400,second")
    assert _until(lambda: len(_rows(db)) == 2)
    assert [row.data_payload for row in _rows(db)] == ["first", "second"]


def test_the_age_of_a_record_counts_from_its_arrival(db, car, subscriber):
    arrival = datetime.datetime(2026, 1, 1, 12, 0, tzinfo=datetime.timezone.utc)
    subscriber._handle_v3_data_record("CAR1", RECORD.split("/"), "*-LOG-Trip,1,86400,x", arrival)
    row, = _rows(db)
    assert row.timestamp.replace(tzinfo=datetime.timezone.utc) == arrival - datetime.timedelta(seconds=60)


def test_a_message_whose_owner_cannot_be_looked_up_is_kept(db, car, subscriber, monkeypatch):
    resolve = mqtt_topic_auth.topic_owner_matches
    failures = [DATABASE_AWAY, DATABASE_AWAY]

    def flaky(*args, **kwargs):
        if failures:
            raise failures.pop()
        return resolve(*args, **kwargs)

    pushed = []
    monkeypatch.setattr(mqtt_topic_auth, "topic_owner_matches", flaky)
    monkeypatch.setattr(subscriber._dispatch_pool, "submit", lambda fn, **kw: pushed.append(kw) or True)
    _receive(subscriber, "ovms/owner/CAR1/notify/alert/alarm", b"Alarm!")
    assert _until(lambda: pushed)
    assert pushed[0]["message_plain"] == "Alarm!"

    failures.extend([DATABASE_AWAY, DATABASE_AWAY])
    _receive(subscriber, RECORD, b"*-LOG-Trip,1,86400,kept")
    assert _until(lambda: len(_rows(db)) == 1)


def test_shutdown_ends_the_wait_for_the_database(db, car, monkeypatch, caplog):
    sub = subscriber_module.MqttNotificationSubscriber()
    called = threading.Event()

    def away(*args, **kwargs):
        called.set()
        raise DATABASE_AWAY

    monkeypatch.setattr(crud.historical_data, "save_historical_data", away)
    _receive(sub, RECORD, b"*-LOG-Trip,1,86400,x")
    assert called.wait(3)
    started = time.monotonic()
    sub.disconnect()
    assert time.monotonic() - started < 3
    assert "a message was lost" in caplog.text


# ---------------------------------------------------------------------------
# the broker is not up yet
# ---------------------------------------------------------------------------

@pytest.fixture
def broker_port(monkeypatch):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    monkeypatch.setattr(settings, "MQTT_BROKER_HOST", "127.0.0.1")
    monkeypatch.setattr(settings, "MQTT_BROKER_PORT", port)
    return port


def test_a_broker_that_starts_later_is_found(broker_port):
    """Both start with the host; the subscriber connects once the broker is there."""
    sub = subscriber_module.MqttNotificationSubscriber()
    sub.connect("user", "password")
    try:
        time.sleep(0.3)
        with socket.socket() as broker:
            broker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            broker.bind(("127.0.0.1", broker_port))
            broker.listen(1)
            broker.settimeout(10)
            connection, _ = broker.accept()
            connection.close()
    finally:
        sub.disconnect()


def test_a_subscriber_that_never_connected_can_be_stopped(broker_port):
    sub = subscriber_module.MqttNotificationSubscriber()
    sub.connect("user", "password")
    time.sleep(0.2)
    started = time.monotonic()
    sub.disconnect()
    assert time.monotonic() - started < 5
    assert sub._client._thread is None


def test_the_persistent_session_id_is_stable_and_not_guessable(monkeypatch):
    first = subscriber_module._persistent_client_id()
    assert first == subscriber_module._persistent_client_id()
    assert first.startswith("pyovms_notification_subscriber-")
    assert settings.SECRET_KEY_JWT not in first
    monkeypatch.setattr(settings, "SECRET_KEY_JWT", "another-secret")
    assert subscriber_module._persistent_client_id() != first


# ---------------------------------------------------------------------------
# what a vehicle on both protocols says twice
# ---------------------------------------------------------------------------

def test_the_discarded_copy_does_not_use_up_the_rate_limit(db, car, dispatched):
    car.protocol, car.notification_preference = "both", "v3"
    db.commit()
    crud.push_subscription.add_manual_ntfy(db, car.id, "topic")
    db.commit()
    for text in ("stopped", "complete", "range"):
        _notify(text, source="v2")
        _notify(text, source="v3")
    assert dispatched.sent == ["stopped", "complete", "range"]


def test_the_owners_own_message_is_no_duplicate(db, car, dispatched):
    car.protocol, car.notification_preference = "both", "v3"
    db.commit()
    crud.push_subscription.add_manual_ntfy(db, car.id, "topic")
    db.commit()
    _notify("test", source="manual")
    assert dispatched.sent == ["test"]


# ---------------------------------------------------------------------------
# which failures are worth another attempt
# ---------------------------------------------------------------------------

def _http_error(status):
    response = requests.Response()
    response.status_code = status
    response._content = b"{}"
    return firebase_utils.handle_platform_error_from_requests(
        requests.exceptions.HTTPError("x", response=response))


@pytest.mark.parametrize("error", [
    firebase_utils.handle_requests_error(requests.exceptions.ReadTimeout("t")),
    messaging.QuotaExceededError("429"),
    google_auth_exceptions.TransportError("oauth2.googleapis.com unreachable"),
    google_auth_exceptions.RefreshError("503", retryable=True),
    _http_error(429), _http_error(500), _http_error(502), _http_error(503), _http_error(504),
    smtplib.SMTPAuthenticationError(454, b"4.7.0 Temporary authentication failure"),
], ids=repr)
def test_a_temporary_failure_is_retried(error):
    assert is_transient(error)


@pytest.mark.parametrize("error", [
    google_auth_exceptions.RefreshError("invalid_grant"),
    firebase_exceptions.UnknownError("no response at all"),
    smtplib.SMTPAuthenticationError(535, b"5.7.8 Bad credentials"),
], ids=repr)
def test_a_final_failure_is_not(error):
    assert not is_transient(error)


@pytest.mark.parametrize("send", [
    lambda: fcm_channel.send_fcm_notification("tok", "t", "b"),
    lambda: fcm_channel.send_fcm_badge_reset("tok"),
], ids=["notification", "badge reset"])
def test_fcm_hands_a_temporary_failure_to_the_dispatcher(monkeypatch, send):
    def fail(message):
        raise google_auth_exceptions.TransportError("unreachable")

    monkeypatch.setattr(fcm_channel, "_firebase_app_initialized", True)
    monkeypatch.setattr(fcm_channel.messaging, "send", fail)
    with pytest.raises(google_auth_exceptions.TransportError):
        send()


def test_fcm_does_not_hold_a_worker_for_minutes(monkeypatch, tmp_path):
    key = tmp_path / "key.json"
    key.write_text("{}")
    options = []
    monkeypatch.setattr(fcm_channel, "_firebase_app_initialized", False)
    monkeypatch.setattr(settings, "FCM_CREDENTIALS_PATH", str(key))
    monkeypatch.setattr(fcm_channel.credentials, "Certificate", lambda path: "credential")
    monkeypatch.setattr(fcm_channel.firebase_admin, "initialize_app",
                        lambda credential, opts=None: options.append(opts))
    fcm_channel.initialize_firebase_app()
    assert options == [{"httpTimeout": fcm_channel.HTTP_TIMEOUT_SECONDS}]
    # As long as a push to any other host may take.
    assert fcm_channel.HTTP_TIMEOUT_SECONDS <= outbound.TOTAL_TIMEOUT_SECONDS


# ---------------------------------------------------------------------------
# only a dead target is removed
# ---------------------------------------------------------------------------

def test_a_wrong_firebase_key_file_deletes_nothing(db, car, dispatched, monkeypatch):
    """Every token answers like this then, and the right file does not bring them back."""
    crud.push_subscription.upsert_subscription(db, car.id, "phone", "fcm", "token")
    db.commit()

    def mismatch(message):
        raise messaging.SenderIdMismatchError("SENDER_ID_MISMATCH")

    monkeypatch.setattr(fcm_channel, "_firebase_app_initialized", True)
    monkeypatch.setattr(fcm_channel.messaging, "send", mismatch)
    _notify()
    assert fcm_channel.send_fcm_badge_reset("token") is False
    db.expire_all()
    assert db.query(models_db.PushSubscription).count() == 1


@pytest.mark.parametrize("renewed", [True, False])
def test_a_target_renewed_meanwhile_is_kept(db, car, dispatched, monkeypatch, renewed):
    """Re-registering updates the row in place, so its id may name a new target by now."""
    crud.push_subscription.upsert_subscription(db, car.id, "phone", "up", "https://old.example/x")
    db.commit()

    def gone(**kwargs):
        if renewed:
            other = SessionLocal()
            crud.push_subscription.upsert_subscription(other, car.id, "phone", "up", "https://new.example/x")
            other.commit()
            other.close()
        raise InvalidPushTargetError("gone")

    monkeypatch.setattr(dispatcher, "send_unified_push_notification", gone)
    _notify()
    db.expire_all()
    left = [sub.endpoint for sub in db.query(models_db.PushSubscription).all()]
    assert left == (["https://new.example/x"] if renewed else [])


# ---------------------------------------------------------------------------
# ntfy: whose credentials, and which topic
# ---------------------------------------------------------------------------

@pytest.fixture
def ntfy_requests(monkeypatch):
    seen = []
    monkeypatch.setattr(ntfy_channel, "post",
                        lambda url, headers=None, data=None: seen.append((url, headers)) or (200, ""))
    for name, value in (("NTFY_SERVER", "https://operator.example"), ("NTFY_AUTH_METHOD", "bearer"),
                        ("NTFY_AUTH_TOKEN", "tk_operator"), ("NTFY_AUTH_USER", "operator"),
                        ("NTFY_AUTH_PASSWORD", "operator-password")):
        monkeypatch.setattr(settings, name, value)
    return seen


@pytest.mark.parametrize("url", [None, "", "https://operator.example", "https://operator.example/"])
def test_the_operators_own_server_gets_them_however_it_is_written(ntfy_requests, url):
    ntfy_channel.send_ntfy_notification("topic", "t", "b", server_url=url)
    (_, headers), = ntfy_requests
    assert headers["Authorization"] == "Bearer tk_operator"


@pytest.mark.parametrize("auth", [
    {}, {"auth_method": "bearer"}, {"auth_method": "query"},
    {"auth_method": "basic"}, {"auth_method": "basic", "auth_user": "me"},
])
def test_the_operators_credentials_stay_on_the_operators_server(ntfy_requests, auth):
    ntfy_channel.send_ntfy_notification("topic", "t", "b", server_url="https://user.example", **auth)
    (url, headers), = ntfy_requests
    assert url == "https://user.example/topic"
    assert "Authorization" not in headers


def test_they_are_still_used_there(ntfy_requests):
    ntfy_channel.send_ntfy_notification("topic", "t", "b")
    (url, headers), = ntfy_requests
    assert url == "https://operator.example/topic"
    assert headers["Authorization"] == "Bearer tk_operator"


def test_ntfy_headers_are_utf8_whatever_the_text(ntfy_requests):
    """A tag outside latin-1 raised in http.client and the notification was lost."""
    assert ntfy_channel.send_ntfy_notification("topic", "⚠️ Voilà", "b", tags=["größe_日本", "a\r\nb"])
    (_url, headers), = ntfy_requests
    assert headers["Title"].encode("latin-1").decode("utf-8") == "⚠️ Voilà"
    assert headers["Tags"].encode("latin-1").decode("utf-8") == "größe_日本,a b"


@pytest.mark.parametrize("topic", ["mein auto/alarm", "größe", "https://ntfy.sh/foo", "..", "a" * 101])
def test_a_topic_that_cannot_be_sent_to_is_refused_when_entered(topic):
    from app.routers.api.main import NtfySubscriptionRequest

    with pytest.raises(ValueError, match="Invalid ntfy topic"):
        NtfySubscriptionRequest(topic=topic)


def test_the_web_form_checks_topic_and_server_and_keeps_the_token(db, car, monkeypatch):
    """Two token fields share one name in the form and both are submitted."""
    from fastapi.testclient import TestClient

    from app.database import get_db
    from app.dependencies import require_current_user_from_cookie_fully_authenticated as current_user
    from app.main import app
    from app.routers.ui import vehicles as ui_vehicles
    from app.utils.crypto import decrypt_data

    monkeypatch.setattr(ui_vehicles, "verify_csrf_token", lambda request, token: None)
    owner = db.get(models_db.User, car.owner_id)
    monkeypatch.setitem(app.dependency_overrides, current_user, lambda: owner)
    monkeypatch.setitem(app.dependency_overrides, get_db, lambda: db)
    client = TestClient(app, follow_redirects=False)
    url = "/vehicle/CAR1/push/add-ntfy"

    def add(**fields):
        response = client.post(url, data={"csrf_token": "x", **fields})
        assert response.status_code == 303
        return response.headers["location"]

    assert "error_message=" in add(ntfy_topic="mein auto")
    assert "error_message=" in add(ntfy_topic="alarm", ntfy_server_url="http://127.0.0.1\\@8.8.8.8")
    assert db.query(models_db.PushSubscription).count() == 0

    assert "success_message=" in add(
        ntfy_topic="/alarm/", ntfy_server_url=" https://ntfy.example ", ntfy_auth_method="bearer",
        ntfy_auth_token=["tk_mine", ""], ntfy_auth_user="", ntfy_auth_password="")
    sub, = db.query(models_db.PushSubscription).all()
    assert (sub.endpoint, sub.ntfy_server_url) == ("alarm", "https://ntfy.example")
    assert decrypt_data(sub.ntfy_auth_token) == "tk_mine"

    # What was typed for a method given up again is not this method's token.
    add(ntfy_topic="query", ntfy_auth_method="query", ntfy_auth_token=["tk_bearer", "tk_query"])
    sub = db.query(models_db.PushSubscription).filter_by(endpoint="query").one()
    assert decrypt_data(sub.ntfy_auth_token) == "tk_query"


# ---------------------------------------------------------------------------
# what is written down
# ---------------------------------------------------------------------------

def test_the_text_of_a_notification_is_not_logged(subscriber, monkeypatch, caplog):
    monkeypatch.setattr(mqtt_topic_auth, "topic_owner_matches", lambda *a: True)
    monkeypatch.setattr(subscriber._dispatch_pool, "submit", lambda fn, **kw: True)
    with caplog.at_level(logging.DEBUG):
        _receive(subscriber, "ovms/owner/CAR1/notify/info/sim", b"SIM PIN 4711")
        _receive(subscriber, "ovms/owner/CAR1/notify/info/sim", b"SIM PIN 4712")
    assert "CAR1" in caplog.text
    assert "4711" not in caplog.text and "4712" not in caplog.text


def test_a_unified_push_endpoint_is_not_logged(monkeypatch, caplog):
    endpoint = "https://ntfy.sh/upSECRET?up=1"
    answers = iter([(200, ""), (400, "no"), (400, "no")])
    monkeypatch.setattr(up_channel, "post", lambda *a, **kw: next(answers))
    with caplog.at_level(logging.DEBUG):
        up_channel.send_unified_push_notification(endpoint, "t", "b")
        up_channel.send_unified_push_notification(endpoint, "t", "b")
        up_channel.send_unified_push_badge_reset(endpoint)
    assert "ntfy.sh" in caplog.text and "SECRET" not in caplog.text


def test_userinfo_of_an_ntfy_server_is_not_logged(monkeypatch, caplog):
    answers = iter([(200, ""), (403, "no"), (503, "")])
    monkeypatch.setattr(ntfy_channel, "post", lambda *a, **kw: next(answers))
    with caplog.at_level(logging.DEBUG):
        for _ in range(2):
            ntfy_channel.send_ntfy_notification("topic", "t", "b", server_url="https://me:hunter2@ntfy.example")
        with pytest.raises(Exception) as caught:
            ntfy_channel.send_ntfy_notification("topic", "t", "b", server_url="https://me:hunter2@ntfy.example")
    assert "hunter2" not in caplog.text + str(caught.value)


def test_a_retry_is_logged_without_the_url(monkeypatch, caplog):
    def fail(**kwargs):
        raise OutboundTransportError("push.example: ConnectTimeout")

    monkeypatch.setattr(dispatcher._retry_scheduler, "schedule", lambda delay, fn: True)
    outcome = dispatcher._send_one(dispatcher.DispatchTarget("UnifiedPush", fail, {}), "CAR1")
    assert outcome.retrying
    assert "push.example: ConnectTimeout" in caplog.text


# ---------------------------------------------------------------------------
# a payload that is not UTF-8
# ---------------------------------------------------------------------------

def test_a_text_that_is_not_utf8_is_delivered(subscriber, monkeypatch):
    """A forwarded SMS need not be UTF-8."""
    pushed = []
    monkeypatch.setattr(mqtt_topic_auth, "topic_owner_matches", lambda *a: True)
    monkeypatch.setattr(subscriber._dispatch_pool, "submit", lambda fn, **kw: pushed.append(kw) or True)
    _receive(subscriber, "ovms/owner/CAR1/notify/info/sms", b"Gr\xfc\xdfe\x00 vom Netz")
    assert pushed[0]["message_plain"] == "Gr\ufffd\ufffde vom Netz"
