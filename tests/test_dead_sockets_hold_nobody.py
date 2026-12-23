"""Closing a socket is bounded, and the broadcaster does not wait for it: the close frame
goes through the same full TCP window the timed-out send did.
"""

import asyncio

import pytest
from starlette.websockets import WebSocketState

from app.config import settings
from app.websocket_manager import WebSocketConnectionManager
from app.websocket_manager import manager as ws_manager


class StuckWebSocket:
    """A peer that reads nothing: neither a frame nor the close goes out."""

    def __init__(self):
        self.application_state = self.client_state = WebSocketState.CONNECTED
        self.close_calls = 0
        self.closing = False

    async def accept(self):
        pass

    async def send_bytes(self, data):
        await asyncio.Event().wait()

    async def close(self, code=1000, reason=None):
        self.close_calls += 1
        self.closing = True
        try:
            await asyncio.Event().wait()
        finally:
            self.closing = False


@pytest.fixture(autouse=True)
def _short_timeout(monkeypatch):
    monkeypatch.setattr(settings, "WS_SEND_TIMEOUT_SECONDS", 0.2)


def _run(scenario):
    # Generous: only an unbounded wait runs into it, not a busy machine.
    asyncio.run(asyncio.wait_for(scenario(), timeout=30))


@pytest.mark.parametrize("send", ["broadcast_to_topic", "drop_topic"])
def test_a_sender_waits_for_the_send_and_not_for_the_close(send):
    async def scenario():
        manager = WebSocketConnectionManager()
        sockets = [StuckWebSocket() for _ in range(1 if send == "drop_topic" else 3)]
        for i, ws in enumerate(sockets):
            await manager.connect(ws, f"stuck_{i}", user_id=i)
            await manager.subscribe(f"stuck_{i}", "vehicle:CAR1")

        await getattr(manager, send)("vehicle:CAR1", *([{}] if send == "broadcast_to_topic" else []))
        assert len(manager._closing) == len(sockets), "returned with the closes still under way"
        assert manager.active_connections == {} and manager.subscriptions == {}

        await asyncio.gather(*manager._closing)  # each is given up on after the timeout
        assert [ws.close_calls for ws in sockets] == [1] * len(sockets)

    _run(scenario)


def test_the_sockets_of_an_account_are_closed_together_and_in_bounded_time():
    async def scenario():
        manager = WebSocketConnectionManager()
        sockets = [StuckWebSocket() for _ in range(5)]
        for i, ws in enumerate(sockets):
            await manager.connect(ws, f"stuck_{i}", user_id=1)
        closing = asyncio.create_task(manager.disconnect_user(1))
        for _ in range(20):  # turns of the loop, not time: enough to start, far from a timeout
            await asyncio.sleep(0)
        assert all(ws.closing for ws in sockets), "one after the other, the last waits for four timeouts"
        assert await closing == 5
        assert manager.active_connections == {} and manager.connection_users == {}

    _run(scenario)


def test_the_log_viewer_without_a_log_file_leaves_no_registration(monkeypatch):
    from app.routers import ws as ws_router

    class Admin:
        id, username, is_admin = 1, "root", True

    async def _admin(websocket):
        return Admin()

    class Viewer(StuckWebSocket):
        def __init__(self):
            super().__init__()
            self.sent = []
            self.state = type("State", (), {})()

        async def send_json(self, data):
            self.sent.append(data)

        async def close(self, code=1000, reason=None):
            self.application_state = WebSocketState.DISCONNECTED

    monkeypatch.setattr(ws_router, "_authenticate_websocket", _admin)
    monkeypatch.setattr(settings, "LOG_FILE", "")
    before = dict(ws_manager.active_connections)
    viewer = Viewer()
    _run(lambda: ws_router.websocket_logs_endpoint(viewer))
    assert viewer.sent == [{"type": "error", "message": "Log file not found"}]
    assert ws_manager.active_connections == before
