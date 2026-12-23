"""A server whose migrations fail does not start; one whose database is late waits for it.
"""

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy.exc import OperationalError, ProgrammingError

from app import bootstrap

REPO_ROOT = Path(__file__).resolve().parent.parent


def _refused():
    return OperationalError("SELECT 1", {}, Exception("connection refused"))


@pytest.fixture
def upgrades(monkeypatch):
    calls = []
    monkeypatch.setattr(bootstrap.alembic_command, "upgrade", lambda *a: calls.append(a[1]))
    monkeypatch.setattr(bootstrap, "DB_STARTUP_RETRY_SECONDS", 0.01)
    return calls


def test_a_late_database_is_waited_for(monkeypatch, upgrades):
    answers = [_refused(), _refused(), None]

    def probe():
        error = answers.pop(0)
        if error:
            assert upgrades == [], "migrated without a connection"
            raise error

    monkeypatch.setattr(bootstrap, "_probe_database", probe)
    asyncio.run(bootstrap.run_migrations())
    assert answers == [] and upgrades == ["head"]


def test_a_database_that_stays_away_stops_the_start(monkeypatch, upgrades):
    monkeypatch.setattr(bootstrap, "DB_STARTUP_WAIT_SECONDS", 0.05)

    def probe():
        raise _refused()

    monkeypatch.setattr(bootstrap, "_probe_database", probe)
    with pytest.raises(OperationalError):
        asyncio.run(bootstrap.run_migrations())
    assert upgrades == []


@pytest.mark.parametrize("error", [
    ProgrammingError("ALTER TABLE", {}, Exception("column exists")),
    # OperationalError is also what SQLite calls "no such column": not retried either.
    OperationalError("ALTER TABLE", {}, Exception("no such column")),
])
def test_a_failed_migration_stops_the_start_and_is_not_repeated(monkeypatch, upgrades, error):
    monkeypatch.setattr(bootstrap, "_probe_database", lambda: None)
    attempts = []

    def upgrade(*args):
        attempts.append(1)
        raise error

    monkeypatch.setattr(bootstrap.alembic_command, "upgrade", upgrade)
    with pytest.raises(type(error)):
        asyncio.run(bootstrap.run_migrations())
    assert attempts == [1]


def test_the_wait_is_long_enough_for_a_reboot():
    assert bootstrap.DB_STARTUP_WAIT_SECONDS >= 30


def test_an_empty_sqlite_database_is_migrated_to_the_present_schema(tmp_path):
    """The real chain, in a process of its own: the suite's engine is bound already."""
    script = (
        "import asyncio\n"
        "from app import bootstrap, crud\n"
        "from app.database import SessionLocal\n"
        "import app.services.charge_logger.models\n"
        "asyncio.run(bootstrap.run_migrations())\n"
        "asyncio.run(bootstrap.run_migrations())\n"
        "db = SessionLocal()\n"
        "print('vehicles', crud.vehicle.get_vehicle_by_vehicle_id(db, 'X'))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=REPO_ROOT, capture_output=True, text=True, timeout=60,
        env={**os.environ, "DATABASE_URL": f"sqlite:///{tmp_path / 'fresh.db'}"},
    )
    assert result.returncode == 0, result.stderr[-2000:]
    assert "vehicles None" in result.stdout


def test_the_service_unit_waits_for_the_database_and_lets_it_finish():
    unit = (REPO_ROOT / "install.sh").read_text(encoding="utf-8").split("Description=PyOVMS - ")[1].split("[Install]")[0]
    settings = dict(line.split("=", 1) for line in unit.splitlines() if "=" in line and not line.startswith("#"))
    assert {"postgresql.service", "flashmq.service", "mosquitto.service"} <= set(settings["After"].split())
    # The shutdown's own bounds: capture and ACL write, notification pools, history, fan-out, mail.
    assert int(settings["TimeoutStopSec"]) >= 90
