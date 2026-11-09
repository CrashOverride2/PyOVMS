"""
A retained notify message is a replay and an empty one is a deletion — neither may be
pushed or stored. The live copy arrives with retain=0.
"""

from types import SimpleNamespace

import pytest

from app import mqtt_notification_subscriber as module


@pytest.fixture
def subscriber(monkeypatch):
    monkeypatch.setattr(module.mqtt_topic_auth, "topic_owner_matches", lambda *a: True)
    sub = module.MqttNotificationSubscriber()
    submitted = []
    monkeypatch.setattr(sub._dispatch_pool, "submit", lambda fn, **kw: submitted.append(("push", kw)) or True)
    monkeypatch.setattr(sub._data_pool, "submit", lambda fn, *a: submitted.append(("data", a)) or True)
    sub.submitted = submitted
    return sub


def _msg(topic, payload, retain):
    return SimpleNamespace(topic=topic, payload=payload, retain=retain)


ALERT = "ovms/owner/CAR1/notify/alert/alarm/sounding"
RECORD = "ovms/owner/CAR1/notify/data/xgps/1/0"
CRASH = "ovms/owner/CAR1/notify/data/debug/crash/1/0"


@pytest.mark.parametrize("topic, payload", [(ALERT, b"Alarm sounding"), (RECORD, b"52.1,8.6")])
def test_a_retained_notify_message_is_ignored(subscriber, topic, payload):
    subscriber._on_message(None, None, _msg(topic, payload, retain=True))
    assert subscriber.submitted == []


@pytest.mark.parametrize("topic", [ALERT, CRASH])
def test_an_empty_payload_is_a_deletion_not_a_notification(subscriber, topic):
    subscriber._on_message(None, None, _msg(topic, b"", retain=False))
    assert subscriber.submitted == []


def test_the_live_copy_is_still_handled(subscriber):
    subscriber._on_message(None, None, _msg(ALERT, b"Alarm sounding", retain=False))
    subscriber._on_message(None, None, _msg(RECORD, b"52.1,8.6", retain=False))
    assert [kind for kind, _ in subscriber.submitted] == ["push", "data"]
