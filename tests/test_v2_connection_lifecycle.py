"""The V2 TCP server against real sockets: who may hold it up, and who is let go.
"""
import asyncio
import base64
import socket
import struct
import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from app import connection_manager as cm
from app import crud, tcp_server
from app.database import Base
from app.models import api as models_api
from app.models import db as models_db
from app.protocols.v2 import auth, crypto
from app.protocols.v2 import main as v2_main
from app.security_manager import security_manager
from app.services.charge_logger import models as charge_models  # noqa: F401 (registers ChargeLog)
from app.utils import db_errors
from app.utils.crypto import encrypt_data


@pytest.fixture()
def factory(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path}/v2.db", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    make = sessionmaker(bind=engine)
    with make() as db:
        owner = models_db.User(username="owner", email="o@example.invalid", hashed_password="x", is_active=True)
        db.add(owner)
        db.commit()
        db.add(models_db.Vehicle(vehicle_id="CAR1", owner_id=owner.id, protocol="v2",
                                 encrypted_server_password=encrypt_data("pw")))
        db.commit()
    for module in (tcp_server, auth, v2_main):
        monkeypatch.setattr(module, "SessionLocal", make)
    import app.database
    monkeypatch.setattr(app.database, "SessionLocal", make)
    monkeypatch.setattr(security_manager, "is_blocked", lambda *a, **k: False)
    failures = []
    monkeypatch.setattr(security_manager, "record_failure", lambda *a, **k: failures.append(a))
    make.failures = failures
    cm.manager.car_connections.clear()
    cm.manager.app_connections.clear()
    tcp_server._per_ip_count.clear()
    yield make
    engine.dispose()


class _Client:
    async def open(self, port):
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", port)
        return self

    async def login(self, kind="C", password="pw"):
        token = "tok" + kind
        self.writer.write(f"MP-{kind} 0 {token} {crypto.calculate_hmac_b64digest(password, token)} CAR1\r\n".encode())
        answer = (await asyncio.wait_for(self.reader.readline(), 5)).decode().split()
        if not answer:
            return None
        key = crypto.calculate_hmac_digest(password, answer[2] + token)
        self.tx, self.rx = crypto.create_rc4_cipher(key), crypto.create_rc4_cipher(key)
        return self

    def send(self, payload: bytes):
        self.writer.write(base64.b64encode(self.tx.encrypt(b"MP-0 " + payload)) + b"\r\n")

    async def receive(self, code, within=5):
        while True:
            line = await asyncio.wait_for(self.reader.readline(), within)
            if not line:
                return None
            text = self.rx.decrypt(base64.b64decode(line)).decode()
            if text.startswith(f"MP-0 {code}"):
                return text[6:]

    async def is_closed(self, within=5):
        async def drain():
            while await self.reader.readline():
                pass
        try:
            await asyncio.wait_for(drain(), within)
        except asyncio.TimeoutError:
            return False
        except ConnectionError:
            pass
        return True


def _run(scenario):
    """Run `scenario(port)` against the real connection handler on a loopback port."""
    async def main():
        tcp_server._init_connection_limiters()
        cm.manager.bind_loop(asyncio.get_running_loop())
        server = await tcp_server._start_server(tcp_server.client_connection_handler, "127.0.0.1", 0)
        try:
            return await scenario(server.sockets[0].getsockname()[1])
        finally:
            await cm.manager.close_all_connections()
            cm.manager.bind_loop(None)
            server.close()
    return asyncio.run(main())


# --- without a login -------------------------------------------------------------------

def test_a_rejected_client_is_not_waited_for(factory, monkeypatch):
    """The rejection ran `wait_closed()` under a lock every other connection needs."""
    async def never(self):
        await asyncio.sleep(60)

    async def scenario(port):
        held = [await _Client().open(port) for _ in range(tcp_server._MAX_CONNECTIONS_PER_IP)]
        await asyncio.sleep(0.1)
        monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", never)
        rejected = [await _Client().open(port) for _ in range(5)]
        assert all([await c.is_closed(2) for c in rejected])
        # A slot freed is a slot usable: the count went down although nothing answered.
        monkeypatch.undo()
        for client in held:
            client.writer.close()
        await asyncio.sleep(0.3)
        assert not tcp_server._per_ip_count
    _run(scenario)


def test_lines_behind_a_failed_login_are_not_read(factory):
    async def scenario(port):
        client = await _Client().open(port)
        client.writer.write(b"MP-A\n" * 2000)
        assert await client.is_closed()
    _run(scenario)
    assert len(factory.failures) == 1


# --- a frame with raw bytes in it --------------------------------------------------------

def test_a_raw_byte_in_a_text_field_keeps_the_connection(factory):
    """A raw 0xff in a text field does not close the connection."""
    async def scenario(port):
        car = await (await _Client().open(port)).login()
        car.send(b"F3.3.004,VIN\xff\x00X,15,1,RL,Net")
        car.send(b"A")
        assert await car.receive("a") is not None
    _run(scenario)
    with factory() as db:
        stored = crud.vehicle.get_vehicle_by_vehicle_id(db, "CAR1").latest_firmware_msg
    assert "VIN\ufffdX" in stored


def test_ciphers_out_of_step_are_still_an_error():
    good, wrong = crypto.create_rc4_cipher(b"a"), crypto.create_rc4_cipher(b"b")
    with pytest.raises(crypto.DecryptionError):
        crypto.rc4_decrypt_b64(wrong, base64.b64encode(good.encrypt(b"MP-0 A" + b"x" * 40)).decode())


# --- the database away ---------------------------------------------------------------------

def test_a_database_outage_does_not_disconnect_the_car(factory, monkeypatch):
    def away(*args, **kwargs):
        raise OperationalError("SELECT", {}, Exception("connection refused"))

    async def scenario(port):
        car = await (await _Client().open(port)).login()
        with monkeypatch.context() as m:
            m.setattr(crud.vehicle, "update_vehicle_message", away)
            m.setattr(crud.historical_data, "save_historical_data", away)
            car.send(b"S50,K,0,0,done,standard,100,100")
            car.send(b"h7,0,*-Test,1,3600,payload")
            await asyncio.sleep(0.3)
        car.send(b"h8,0,*-Test,1,3600,payload")
        # The record that was not stored is not acknowledged: the module keeps it.
        assert (await car.receive("h")).strip() == "8"
    db_errors._logged_at.clear()
    _run(scenario)


# --- a connection does not outlive what let it in -------------------------------------------

@pytest.mark.parametrize("change", ["password", "deleted", "deactivated", "account"])
def test_a_revocation_closes_car_and_app(factory, change):
    def apply():
        with factory() as db:
            vehicle = crud.vehicle.get_vehicle_by_vehicle_id(db, "CAR1")
            if change == "password":
                crud.vehicle.update_vehicle(db, vehicle.id, models_api.VehicleUpdate(server_password="new-password-1"))
            elif change == "deleted":
                crud.vehicle.delete_vehicle(db, vehicle.id)
            elif change == "deactivated":
                crud.user.update_user(db, vehicle.owner, models_api.UserUpdate(is_active=False))
            else:
                crud.user.delete_user(db, vehicle.owner_id)

    async def scenario(port):
        car = await (await _Client().open(port)).login("C")
        app_client = await (await _Client().open(port)).login("A")
        await asyncio.sleep(0.1)
        await asyncio.to_thread(apply)
        assert await car.is_closed()
        assert await app_client.is_closed()
        assert await (await _Client().open(port)).login("A") is None
    _run(scenario)


def test_an_edit_that_sends_the_password_back_disconnects_nobody(factory):
    def apply():
        with factory() as db:
            vehicle = crud.vehicle.get_vehicle_by_vehicle_id(db, "CAR1")
            # Eight characters are the least the model takes.
            crud.vehicle.update_vehicle(db, vehicle.id,
                                        models_api.VehicleUpdate.model_construct(
                                            _fields_set={"server_password", "vehicle_name"},
                                            server_password="pw", vehicle_name="Renamed"))

    async def scenario(port):
        car = await (await _Client().open(port)).login("C")
        await asyncio.to_thread(apply)
        assert not await car.is_closed(0.5)
    _run(scenario)


# --- a peer that stops reading ----------------------------------------------------------------

def test_a_peer_that_reads_nothing_is_dropped(factory, monkeypatch):
    monkeypatch.setattr(cm, "_SEND_TIMEOUT_SECONDS", 0.3)

    async def scenario(port):
        car = await (await _Client().open(port)).login("C")
        raw = socket.create_connection(("127.0.0.1", port))
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        raw.sendall(f"MP-A 0 tokA {crypto.calculate_hmac_b64digest('pw', 'tokA')} CAR1\r\n".encode())
        await asyncio.sleep(0.3)
        app_conn, = cm.manager.get_app_connections_for_vehicle("CAR1")
        started = time.monotonic()
        await app_conn.send_encrypted_message("P", "x" * 8_000_000)
        assert time.monotonic() - started < 6
        assert app_conn.closed
        car.send(b"A")
        assert await car.receive("a") is not None
        raw.close()
    _run(scenario)


# --- one vehicle's stored garbage ----------------------------------------------------------------

def test_a_garbled_tpms_frame_does_not_take_the_vehicle_list_down(factory):
    with factory() as db:
        db.query(models_db.Vehicle).update({"latest_tpms_w_msg": "W,abc,20,nan,21,36,22,36,23,1"})
        db.commit()
        info, = cm.manager.get_all_vehicle_infos(db)
    assert [w["pressure_bar"] for w in info.latest_tpms_parsed["wheels"]][:2] == [None, None]


def test_what_was_held_in_memory_goes_with_the_vehicle(factory):
    from app.metrics_manager import metrics_manager
    from app.services.charge_logger.charge_manager import charge_manager

    metrics_manager.update_metric("CAR1", "v.p.latitude", "52.5")
    charge_manager._seen_charging["CAR1"] = True
    with factory() as db:
        crud.vehicle.delete_vehicle(db, crud.vehicle.get_vehicle_by_vehicle_id(db, "CAR1").id)
    assert metrics_manager.get_metrics_for_vehicle("CAR1") is None
    assert "CAR1" not in charge_manager._seen_charging


def test_frames_behind_a_reset_are_still_read(factory, monkeypatch):
    """The alert of a car that lost coverage right after sending it is still read."""
    handled = []
    real = tcp_server.handle_incoming_message

    async def slow(conn, line):
        if conn.authenticated:
            await asyncio.sleep(0.05)  # the reset arrives while the backlog is worked off
        handled.append(line)
        await real(conn, line)

    async def scenario(port):
        monkeypatch.setattr(tcp_server, "handle_incoming_message", slow)
        car = await _Client().open(port)
        await car.login()
        for payload in (b"A", b"A", b"A", b"F1.0,VIN,20,1,TYPE", b"S50,K,220,16,charging"):
            car.send(payload)
        await car.writer.drain()
        await asyncio.sleep(0.1)
        car.writer.get_extra_info("socket").setsockopt(
            socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        car.writer.transport.abort()
        await asyncio.sleep(0.8)
        assert len(handled) == 6, "login and five frames"
        assert not tcp_server._per_ip_count
    _run(scenario)
