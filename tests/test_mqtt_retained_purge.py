"""
Retained purge: a deleted vehicle's retained data is cleared, a live vehicle's never.

The fake broker hides a revoked prefix as FlashMQ does, so the names must be captured
before the revocation and cleared after it.
"""

import asyncio
import datetime
import threading
from types import SimpleNamespace

import paho.mqtt.client as mqtt
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.services.charge_logger.models  # noqa: F401  (Vehicle's relationships name its models)
from app.crud import apikey as crud_apikey
from app.crud import user as crud_user
from app.database import Base
from app.models import api as models_api
from app.models import db as models_db
from app.services import mqtt_auth_manager as auth_module
from app.services import mqtt_retained_purge as purge_module
from app.services import mqtt_sync_worker as worker_module
from app.services.mqtt_retained_purge import RetainedPurge, orphaned_prefixes


@pytest.fixture
def session_factory():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s = Session()
    alice = models_db.User(username="alice", email="a@example.com", hashed_password="x", is_active=True)
    dormant = models_db.User(username="dormant", email="d@example.com", hashed_password="x", is_active=False)
    s.add_all([alice, dormant])
    s.flush()
    s.add_all([
        models_db.Vehicle(vehicle_id="ALICECAR", owner_id=alice.id, protocol="v3", encrypted_server_password=b"x"),
        models_db.Vehicle(vehicle_id="OLDV2", owner_id=alice.id, protocol="v2", encrypted_server_password=b"x"),
        models_db.Vehicle(vehicle_id="PARKED", owner_id=dormant.id, protocol="both", encrypted_server_password=b"x"),
    ])
    s.commit()
    s.close()
    return Session


def _delete_vehicle(session_factory, vehicle_id):
    db = session_factory()
    db.query(models_db.Vehicle).filter_by(vehicle_id=vehicle_id).delete()
    db.commit()
    db.close()


def _add_vehicle(session_factory, vehicle_id, owner="alice"):
    db = session_factory()
    user = db.query(models_db.User).filter_by(username=owner).one()
    db.add(models_db.Vehicle(vehicle_id=vehicle_id, owner_id=user.id, protocol="v3",
                             encrypted_server_password=b"x"))
    db.commit()
    db.close()


def test_only_prefixes_without_a_vehicle_of_that_owner_are_stale():
    known = {("alice", "ALICECAR")}
    topics = [
        "ovms/alice/ALICECAR/metric/v/b/soc",
        "ovms/alice/ALICECAR/client/abc/active",        # the app's flag, the vehicle's prefix
        "ovms/alice/alicecar/metric/v/b/soc",           # spelling the ACL never admits: kept
        "ovms/alice/GONE/metric/v/b/soc",               # deleted vehicle
        "ovms/alice/GONE/client/abc/active",
        "ovms/oldname/ALICECAR/metric/v/b/soc",         # renamed account's old prefix
        "ovms/alice/discovery/client/k1",               # the account's own, it exists
        "ovms/deleted/discovery/client/k1",             # account gone
        "ovms/alice",                                   # too short to name anything
        "other/alice/GONE/x",                           # not ours
    ]
    orphans = orphaned_prefixes(topics, known, usernames={"alice"})
    assert orphans == {
        "ovms/alice/GONE": ["ovms/alice/GONE/client/abc/active", "ovms/alice/GONE/metric/v/b/soc"],
        "ovms/oldname/ALICECAR": ["ovms/oldname/ALICECAR/metric/v/b/soc"],
        "ovms/deleted/discovery": ["ovms/deleted/discovery/client/k1"],
    }


def test_known_owners_keep_a_dormant_account_and_drop_v2(session_factory):
    db = session_factory()
    try:
        known, usernames, count = purge_module._known_owners(db)
    finally:
        db.close()
    # A deactivated owner's vehicle still has its row and gets its login back on
    # reactivation; a V2 vehicle publishes nothing under ovms/.
    assert known == {("alice", "ALICECAR"), ("dormant", "PARKED")}
    assert usernames == {"alice", "dormant"}
    assert count == 3


class FakeBroker:
    """Retained store with FlashMQ's publisher check: a hidden prefix is stored, but
    replayed to nobody."""

    def __init__(self):
        self.stored = set()
        self.hidden = set()
        self.refused = False
        self.on_collect = None
        self.cleared = []
        # Topics whose empty publish gets no PUBACK.
        self.unacked = set()
        # The filters of every SUBSCRIBE, one list per packet.
        self.subscribes = []
        # `ovms/<user>/<segment>` prefixes the last ACL file grants; None: no ACL yet.
        self.granted = None

    def visible(self, topic):
        if self.granted is not None and "/".join(topic.split("/")[:3]) not in self.granted:
            return False
        return not any(topic.startswith(prefix + "/") for prefix in self.hidden)


class FakeSession:
    broker: FakeBroker = None

    def __init__(self, connect_timeout=None):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def collect(self, topic_filters, quiet_seconds=None, max_seconds=None, stop=None):
        b = FakeSession.broker
        b.subscribes.append(list(topic_filters))
        if b.on_collect:
            b.on_collect()
        return {
            f: None if b.refused else {t for t in b.stored if b.visible(t) and mqtt.topic_matches_sub(f, t)}
            for f in topic_filters
        }

    def clear(self, topics, timeout=None):
        b = FakeSession.broker
        acked = {t for t in topics if t not in b.unacked}
        b.cleared.extend(sorted(acked))
        b.stored -= acked
        return acked


@pytest.fixture
def broker(monkeypatch):
    monkeypatch.setattr(purge_module.settings, "MQTT_BROKER_HOST", "localhost")
    monkeypatch.setattr(purge_module.settings, "MQTT_BACKEND_RETAIN_PURGE_PASS", "secret")
    FakeSession.broker = FakeBroker()
    monkeypatch.setattr(purge_module, "_BrokerSession", FakeSession)
    return FakeSession.broker


LIVE = {"ovms/alice/ALICECAR/metric/v/b/soc", "ovms/dormant/PARKED/metric/v/b/soc"}
GONE = {"ovms/alice/GONE/metric/v/p/latitude", "ovms/alice/GONE/client/app1/active"}


def test_a_deletion_is_cleared_although_the_broker_hides_it_after_the_revocation(session_factory, broker):
    """The FlashMQ case: after the ACL write nothing of the prefix is replayed. Only the
    names captured before it can delete it — a sweep alone would find nothing."""
    _add_vehicle(session_factory, "GONE")
    broker.stored = LIVE | GONE
    purge = RetainedPurge(session_factory)

    _delete_vehicle(session_factory, "GONE")
    purge.retire("alice", ["GONE"])
    purge.capture_retiring()                     # the credential worker, before the files
    broker.hidden.add("ovms/alice/GONE")         # the ACL write reaches the broker
    broker.stored |= {"ovms/alice/GONE/metric/v/p/latitude"}  # the module, still connected

    purge.sweep()
    assert broker.stored == LIVE


def test_a_prefix_registered_again_before_the_sweep_keeps_its_data(session_factory, broker):
    _add_vehicle(session_factory, "GONE")
    broker.stored = LIVE | GONE
    purge = RetainedPurge(session_factory)
    _delete_vehicle(session_factory, "GONE")
    purge.retire("alice", ["GONE"])
    purge.capture_retiring()

    _add_vehicle(session_factory, "GONE")
    fresh = "ovms/alice/GONE/metric/v/b/soc"
    broker.stored |= {fresh}
    purge.sweep()
    assert fresh in broker.stored


def test_sweep_clears_visible_leftovers_and_spares_the_rest(session_factory, broker):
    """The Mosquitto default (no publisher check): a sweep finds old leftovers itself."""
    broker.stored = LIVE | GONE | {"ovms/alice/OLDV2/metric/v/b/soc"}
    result = RetainedPurge(session_factory).sweep()
    assert broker.stored == LIVE
    assert result.topics_cleared == 3


def test_a_vehicle_created_while_the_broker_replays_is_spared(session_factory, broker):
    """The database is read after the collection, never before."""
    broker.stored = {"ovms/alice/NEWCAR/metric/v/b/soc"}
    broker.on_collect = lambda: _add_vehicle(session_factory, "NEWCAR")
    RetainedPurge(session_factory).sweep()
    assert broker.cleared == []


def test_an_empty_vehicles_table_deletes_nothing(broker):
    """An empty table under a full broker is the wrong database, not a fleet deletion."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    broker.stored = set(LIVE)
    result = RetainedPurge(sessionmaker(bind=engine)).sweep()
    assert broker.cleared == []
    assert result.skipped


def test_a_refused_subscription_deletes_nothing(session_factory, broker):
    broker.refused = True
    broker.stored = LIVE | GONE
    result = RetainedPurge(session_factory).sweep()
    assert broker.cleared == []
    assert result.skipped == purge_module.SKIPPED_REFUSED


def test_a_wildcard_in_a_name_never_widens_the_capture(session_factory, broker):
    broker.stored = LIVE | GONE
    purge = RetainedPurge(session_factory)
    purge.retire("+", ["GONE"])
    purge.retire("alice", ["#"])
    purge.capture_retiring()
    assert broker.cleared == []


def test_a_requested_sweep_waits_for_the_revocation(broker, monkeypatch):
    """No sweep while the credential worker still has the revocation queued: until the
    broker has the new ACL, the deleted module can publish its data right back."""
    monkeypatch.setattr(purge_module, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(purge_module, "AFTER_REVOCATION_DELAY_SECONDS", 0.0)
    monkeypatch.setattr(purge_module, "FIRST_SWEEP_DELAY_SECONDS", 3600)

    pending = {"value": True}
    purge = RetainedPurge()
    sweeps = []
    monkeypatch.setattr(purge, "sweep", lambda: sweeps.append(1) or purge_module.SweepResult())

    async def scenario():
        shutdown = asyncio.Event()
        task = asyncio.create_task(purge.run(shutdown, lambda: pending["value"]))
        purge.retire("alice", ["GONE"])
        await asyncio.sleep(0.1)
        assert sweeps == []
        pending["value"] = False
        await asyncio.sleep(0.1)
        shutdown.set()
        await task

    asyncio.run(scenario())
    # One request, one sweep: the request is consumed by it.
    assert sweeps == [1]


def _once(fn):
    done = []

    def wrapper():
        if not done:
            done.append(1)
            fn()
    return wrapper


def test_a_deletion_the_acl_query_saw_before_its_retire_is_still_captured(session_factory, broker, acl_world):
    """crud calls retire() after its commit; the worker's ACL query can come in between.
    What the write drops is read off the two files, so the late retire() costs nothing."""
    _add_vehicle(session_factory, "GONE")
    broker.stored = LIVE | GONE
    acl_world.worker.mark_acl_dirty()
    acl_world.run_worker()                       # the file on disk grants GONE
    assert "ovms/alice/GONE" in broker.granted

    _delete_vehicle(session_factory, "GONE")     # committed; retire() not called yet
    acl_world.worker.mark_acl_dirty()
    acl_world.run_worker()
    assert "ovms/alice/GONE" not in broker.granted
    acl_world.purge.retire("alice", ["GONE"])    # crud, a moment too late
    broker.stored.add("ovms/alice/GONE/metric/v/p/latitude")  # the module, before the ACL took

    acl_world.purge.sweep()
    assert broker.stored == LIVE


def test_a_prefix_the_acl_drops_for_a_deactivated_owner_is_kept(session_factory, broker, acl_world):
    """The diff names every prefix the write hides; only stale ones are cleared."""
    broker.stored = set(LIVE)
    acl_world.worker.mark_acl_dirty()
    acl_world.run_worker()
    db = session_factory()
    db.query(models_db.User).filter_by(username="alice").update({"is_active": False})
    db.commit()
    db.close()
    acl_world.worker.mark_acl_dirty()
    acl_world.run_worker()
    assert "ovms/alice/ALICECAR" not in broker.granted
    assert broker.cleared == []


def test_a_capture_against_an_empty_vehicles_table_clears_nothing(broker):
    """At startup against the wrong database the ACL diff drops every prefix."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    broker.stored = set(LIVE)
    RetainedPurge(sessionmaker(bind=engine)).capture_retiring(
        {"ovms/alice/ALICECAR", "ovms/dormant/PARKED"})
    assert broker.cleared == []


def test_a_claimed_job_counts_as_pending_from_the_claim_on():
    """Claiming marks the jobs running under the same lock."""
    worker = worker_module.MqttSyncWorker()
    worker._pending.add(("vehicle", "GONE"))
    assert worker._claim() == {("vehicle", "GONE")}
    assert worker.has_pending_work()


def test_a_prefix_registered_again_during_the_capture_is_not_cleared(session_factory, broker):
    """The database is read again after the collection, before anything is cleared."""
    _add_vehicle(session_factory, "GONE")
    broker.stored = LIVE | GONE
    purge = RetainedPurge(session_factory)
    _delete_vehicle(session_factory, "GONE")
    purge.retire("alice", ["GONE"])
    fresh = "ovms/alice/GONE/metric/v/b/soc"

    def registered_again():
        _add_vehicle(session_factory, "GONE")
        broker.stored.add(fresh)
    broker.on_collect = _once(registered_again)

    purge.capture_retiring()
    assert broker.cleared == []
    assert GONE | {fresh} <= broker.stored


@pytest.mark.parametrize("spoil", ["refused", "shutdown", "unacknowledged"])
def test_captured_names_a_sweep_did_not_clear_are_kept(session_factory, broker, spoil):
    """On FlashMQ the captured names are the only way to reach a revoked prefix; a
    sweep that ends early or loses a PUBACK must hand them to the next one."""
    _add_vehicle(session_factory, "GONE")
    broker.stored = LIVE | GONE
    purge = RetainedPurge(session_factory)
    _delete_vehicle(session_factory, "GONE")
    purge.retire("alice", ["GONE"])
    purge.capture_retiring()
    broker.hidden.add("ovms/alice/GONE")
    republished = "ovms/alice/GONE/metric/v/p/latitude"  # the module, before the ACL took
    broker.stored.add(republished)

    if spoil == "refused":
        broker.refused = True
    elif spoil == "shutdown":
        broker.on_collect = purge._stop.set
    else:
        broker.unacked = {republished}
    purge.sweep()
    assert republished in broker.stored

    broker.refused, broker.on_collect, broker.unacked = False, None, set()
    purge._stop.clear()
    purge.sweep()
    assert broker.stored == LIVE


def test_a_job_waiting_out_its_backoff_does_not_hold_back_the_sweeps(monkeypatch):
    """A job waiting out its backoff does not hold back the sweep."""
    worker = worker_module.MqttSyncWorker()
    worker._requeue({("vehicle", "STUCK")})
    assert not worker.has_pending_work()

    worker._pending.add(("acl", ""))
    assert worker.has_pending_work()

    # Claimed and running is not on the broker yet either.
    during = []
    monkeypatch.setattr(worker, "_apply", lambda jobs: during.append(worker.has_pending_work()) or set())
    asyncio.run(worker._run_once())
    assert during == [True]
    assert not worker.has_pending_work()


# --- every ACL write goes through the capture ------------------------------------


@pytest.fixture
def acl_world(session_factory, broker, monkeypatch, tmp_path):
    """The real ACL writer and credential worker, against a broker that hides whatever
    the ACL file it was handed no longer grants — FlashMQ's publisher check."""
    manager = auth_module.MosquittoAuthManager(
        passwd_path=str(tmp_path / "passwd"), acl_path=str(tmp_path / "acl"))
    purge = RetainedPurge(session_factory)
    worker = worker_module.MqttSyncWorker()
    write = manager._atomic_write

    def write_and_reload(path, lines):
        ok = write(path, lines)
        if path == manager.acl_path:
            broker.granted = {line.split()[-1][:-2] for line in lines if line.startswith("topic readwrite ")}
        return ok

    monkeypatch.setattr(manager, "_atomic_write", write_and_reload)
    monkeypatch.setattr(auth_module, "retained_purge", purge)
    monkeypatch.setattr(worker_module, "mqtt_manager", manager)
    monkeypatch.setattr(worker_module, "SessionLocal", session_factory)
    monkeypatch.setattr(crud_apikey, "mqtt_manager", manager)
    monkeypatch.setattr(crud_apikey, "mqtt_sync_worker", worker)
    monkeypatch.setattr(crud_user, "mqtt_sync_worker", worker)
    monkeypatch.setattr(crud_user, "retained_purge", purge)
    return SimpleNamespace(purge=purge, worker=worker, run_worker=lambda: worker._apply(worker._claim()))


def test_a_key_created_after_a_deletion_does_not_revoke_it_uncaptured(session_factory, broker, acl_world):
    """Deleting vehicle N, then creating the Karto key for N+1, still captures N."""
    _add_vehicle(session_factory, "GONE")
    broker.stored = LIVE | GONE
    _delete_vehicle(session_factory, "GONE")
    acl_world.purge.retire("alice", ["GONE"])

    db = session_factory()
    try:
        alice = db.query(models_db.User).filter_by(username="alice").one()
        crud_apikey.create_api_key(
            db, user_id=alice.id, name="temp-karto-delete-NEXT-1",
            expires_delta=datetime.timedelta(minutes=1), purpose=crud_apikey.KeyPurpose.INTERNAL)
    finally:
        db.close()
    acl_world.run_worker()
    assert "ovms/alice/GONE" not in broker.granted
    broker.stored.add("ovms/alice/GONE/metric/v/p/latitude")  # the module, before the ACL took

    acl_world.purge.sweep()
    assert broker.stored == LIVE


def test_a_rename_with_a_new_password_captures_the_old_prefix(session_factory, broker, acl_world):
    """Rename and password change in one edit retire the old name before any ACL write."""
    broker.stored = set(LIVE)
    db = session_factory()
    try:
        alice = db.query(models_db.User).filter_by(username="alice").one()
        db.add(models_db.ApiKey(key_prefix="dev12345", hashed_key="h" * 64, user_id=alice.id,
                                name="phone", is_active=True, is_device_key=True))
        db.commit()
        crud_user.update_user(db, alice, models_api.UserUpdate(
            username="alice2", password="Another-Str0ng-Passphrase!"))
    finally:
        db.close()
    acl_world.run_worker()
    assert "ovms/alice/ALICECAR" not in broker.granted

    acl_world.purge.sweep()
    assert broker.stored == {"ovms/dormant/PARKED/metric/v/b/soc"}


# --- the broker session itself ----------------------------------------------------


class _Code:
    def __init__(self, failure=False):
        self.is_failure = failure


class FakePahoClient:
    """Enough of paho for _BrokerSession. The replay comes after the SUBACK on a
    thread of its own, as from a real broker."""
    retained: set = set()
    instances: list = []
    REPLAY_DELAY = 0.2
    # False: the broker never answers the SUBSCRIBE.
    ACK = True

    def __init__(self, *args, **kwargs):
        self.subscribes, self.unsubscribes = [], []
        self._mid = 0
        FakePahoClient.instances.append(self)

    def username_pw_set(self, *args):
        pass

    def connect(self, *args, **kwargs):
        pass

    def loop_start(self):
        self.on_connect(self, None, {}, _Code(), None)

    def loop_stop(self):
        pass

    def disconnect(self):
        pass

    def subscribe(self, filters, qos=0):
        self._mid += 1
        names = [f for f, _ in filters]
        self.subscribes.append(names)
        if self.ACK:
            self.on_subscribe(self, None, self._mid, [_Code() for _ in names], None)

        def replay():
            for topic in sorted(FakePahoClient.retained):
                if any(mqtt.topic_matches_sub(f, topic) for f in names):
                    self.on_message(self, None, SimpleNamespace(topic=topic, payload=b"x", retain=True))
        threading.Timer(self.REPLAY_DELAY, replay).start()
        return 0, self._mid

    def unsubscribe(self, filters):
        self._mid += 1
        self.unsubscribes.append(list(filters))
        self.on_unsubscribe(self, None, self._mid, [], None)
        return 0, self._mid

    def publish(self, topic, payload, qos=0, retain=False):
        FakePahoClient.retained.discard(topic)
        return SimpleNamespace(wait_for_publish=lambda timeout: None, is_published=lambda: True)


@pytest.fixture
def paho(monkeypatch):
    monkeypatch.setattr(purge_module.settings, "MQTT_BROKER_HOST", "localhost")
    monkeypatch.setattr(purge_module.settings, "MQTT_BACKEND_RETAIN_PURGE_PASS", "secret")
    monkeypatch.setattr(purge_module, "CAPTURE_QUIET_SECONDS", 0.5)
    monkeypatch.setattr(purge_module.mqtt, "Client", FakePahoClient)
    FakePahoClient.instances = []
    return FakePahoClient


def test_one_subscription_captures_every_retiring_prefix(session_factory, paho):
    """All prefixes are captured in one SUBSCRIBE and one quiet window."""
    gone = {f"ovms/alice/GONE{i}/metric/v/b/soc" for i in range(20)}
    paho.retained = LIVE | gone
    purge = RetainedPurge(session_factory)
    purge.retire("alice", [f"GONE{i}" for i in range(20)])
    purge.capture_retiring()

    [client] = paho.instances
    assert len(client.subscribes) == 1 and len(client.subscribes[0]) == 20
    assert len(client.unsubscribes) == 1
    assert paho.retained == LIVE


def test_shutdown_does_not_cut_short_the_capture_before_a_revocation(session_factory, paho):
    """The shutdown flush revokes after the purge's task has set its stop; the capture
    in front of that revocation must still wait for the replay."""
    _add_vehicle(session_factory, "GONE")
    paho.retained = LIVE | GONE
    purge = RetainedPurge(session_factory)
    _delete_vehicle(session_factory, "GONE")
    purge.retire("alice", ["GONE"])
    purge._stop.set()           # RetainedPurge.run() saw SHUTDOWN_EVENT
    purge.capture_retiring()    # mqtt_sync_worker.flush() → regenerate_acl_file()
    assert paho.retained == LIVE


def test_a_missing_suback_is_logged_as_a_timeout_not_a_refusal(session_factory, paho, monkeypatch, caplog):
    """A missing SUBACK is reported as a timeout, not as a refusal."""
    monkeypatch.setattr(purge_module, "CAPTURE_CONNECT_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(paho, "ACK", False)
    paho.retained = LIVE | GONE
    purge = RetainedPurge(session_factory)
    purge.retire("alice", ["GONE"])
    with caplog.at_level("WARNING", logger=purge_module.logger.name):
        purge.capture_retiring()
    assert "SUBACK" in caplog.text
    assert "refused" not in caplog.text


def test_a_password_write_does_not_wait_for_the_capture(monkeypatch, tmp_path):
    """The capture holds the ACL lock only, never the passwd lock."""
    manager = auth_module.MosquittoAuthManager(
        passwd_path=str(tmp_path / "passwd"), acl_path=str(tmp_path / "acl"))
    capturing, release = threading.Event(), threading.Event()

    class SlowCapture:
        def capture_retiring(self, dropped=()):
            capturing.set()
            release.wait(30)

    monkeypatch.setattr(auth_module, "retained_purge", SlowCapture())

    # One connection for every thread: each would get an empty in-memory database.
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)

    def regenerate():
        db = sessionmaker(bind=engine)()
        try:
            manager.regenerate_acl_file(db)
        finally:
            db.close()

    acl_writer = threading.Thread(target=regenerate)
    acl_writer.start()
    try:
        assert capturing.wait(5)
        key_writer = threading.Thread(target=manager.add_api_key_user, args=("abcd1234", "k" * 43))
        key_writer.start()
        key_writer.join(5)
        assert not key_writer.is_alive(), "the password write waited for the capture"
        assert (tmp_path / "passwd").read_text().startswith("abcd1234:")
    finally:
        release.set()
        acl_writer.join(5)
