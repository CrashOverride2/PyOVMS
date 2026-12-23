"""The MQTT clients must come up on their own when the broker does so after them.
"""
import asyncio
import socket
import threading
import time

import pytest

from app import mqtt_interactive_client, mqtt_metrics_subscriber
from app.config import settings


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.parametrize("client", [
    mqtt_metrics_subscriber.MqttMetricsSubscriber,
    mqtt_interactive_client.MqttInteractiveClient,
])
def test_a_broker_that_starts_later_is_reached(client, monkeypatch):
    port = _free_port()
    monkeypatch.setattr(settings, "MQTT_BROKER_HOST", "127.0.0.1")
    monkeypatch.setattr(settings, "MQTT_BROKER_PORT", port)
    subject = client()
    subject.connect("user", "password")
    try:
        time.sleep(0.2)  # the first attempt is refused
        with socket.create_server(("127.0.0.1", port)) as broker:
            broker.settimeout(10)
            conn, _ = broker.accept()
            with conn:
                conn.settimeout(5)
                assert conn.recv(1) == b"\x10"  # CONNECT
    finally:
        subject.disconnect()


def test_a_client_that_never_connected_disconnects_at_once(monkeypatch):
    monkeypatch.setattr(settings, "MQTT_BROKER_HOST", "127.0.0.1")
    monkeypatch.setattr(settings, "MQTT_BROKER_PORT", _free_port())
    subject = mqtt_metrics_subscriber.MqttMetricsSubscriber()
    subject.connect("user", "password")
    started = time.monotonic()
    subject.disconnect()
    assert time.monotonic() - started < 5


def test_a_reply_wakes_an_idle_loop():
    """A future set from paho's thread wakes nobody; it has to go through its loop."""
    client = mqtt_interactive_client.MqttInteractiveClient()

    async def wait():
        future = asyncio.get_running_loop().create_future()
        client.command_futures["a"] = future
        threading.Timer(0.05, client._settle, (future, "ok")).start()
        started = time.monotonic()
        assert await asyncio.wait_for(future, 5) == "ok"
        return time.monotonic() - started

    assert asyncio.run(wait()) < 1


def test_a_lost_broker_cancels_every_waiting_command():
    client = mqtt_interactive_client.MqttInteractiveClient()

    async def wait():
        futures = [asyncio.get_running_loop().create_future() for _ in range(3)]
        client.command_futures.update(enumerate(futures))
        await asyncio.to_thread(client._on_disconnect, None, None, 1)
        await asyncio.sleep(0)
        return [f.cancelled() for f in futures]

    assert asyncio.run(wait()) == [True] * 3
