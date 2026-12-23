"""The security audit log can grow for good, so nothing may read or delete it in one piece.
"""

import datetime

import pytest
from fastapi.testclient import TestClient

from app import lifespan
from app.config import Settings, settings
from app.database import Base, SessionLocal, engine, get_db
from app.dependencies import require_admin_user_from_cookie_or_api
from app.main import app
from app.models import db as models_db

NOW = datetime.datetime.now(datetime.timezone.utc)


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
    db.query(models_db.SecurityEvent).delete()
    db.commit()
    yield


def _event(event_type, severity="info", ip=None, *, days=0.0, minutes=0):
    return models_db.SecurityEvent(event_type=event_type, severity=severity, ip_address=ip,
                                   created_at=NOW - datetime.timedelta(days=days, minutes=minutes))


# --- statistics -----------------------------------------------------------------------

def test_the_statistics_are_counted_by_the_database(db, monkeypatch):
    db.add_all([
        _event("login_failed", "warning", "1.1.1.1"), _event("login_failed", "warning", "2.2.2.2"),
        _event("totp_failed", "warning", "2.2.2.2"), _event("webauthn_failed", "error", "2.2.2.2"),
        _event("login_failed", "warning", None), _event("login_success", "info", "1.1.1.1"),
        _event("ip_blocked", "critical", "2.2.2.2", minutes=5), _event("ip_blocked", "critical", "3.3.3.3", minutes=1),
        _event("login_failed", "warning", "9.9.9.9", days=3),
    ])
    db.commit()
    blocked_at = {e.ip_address: e.created_at.isoformat() for e in
                  db.query(models_db.SecurityEvent).filter_by(event_type="ip_blocked")}

    def _get_db():
        with SessionLocal() as session:
            yield session

    app.dependency_overrides[get_db] = _get_db
    app.dependency_overrides[require_admin_user_from_cookie_or_api] = lambda: None
    try:
        body = TestClient(app).get("/api/v1/security/statistics?hours=24").json()
    finally:
        app.dependency_overrides.clear()

    assert body == {
        "total_events": 8,
        "severity_counts": {"warning": 4, "error": 1, "info": 1, "critical": 2},
        "event_type_counts": {"login_failed": 3, "totp_failed": 1, "webauthn_failed": 1,
                              "login_success": 1, "ip_blocked": 2},
        "failed_logins_by_ip": [{"ip": "2.2.2.2", "count": 3}, {"ip": "1.1.1.1", "count": 1}],
        "blocked_ips": [{"ip": "3.3.3.3", "blocked_at": blocked_at["3.3.3.3"]},
                        {"ip": "2.2.2.2", "blocked_at": blocked_at["2.2.2.2"]}],
    }


# --- retention ------------------------------------------------------------------------

def _kept(db):
    db.rollback()
    return sorted(e.event_type for e in db.query(models_db.SecurityEvent))


def test_everything_is_kept_by_default(db):
    assert Settings.model_fields["SECURITY_EVENTS_RETENTION_DAYS"].default == 0
    db.add(_event("ancient", days=5000))
    db.commit()
    assert lifespan.purge_old_security_events(db) == 0
    assert _kept(db) == ["ancient"]


@pytest.mark.parametrize("old,batches", [(0, 1), (4, 1), (5, 2), (12, 3)])
def test_a_set_retention_deletes_in_batches(db, monkeypatch, old, batches):
    monkeypatch.setattr(settings, "SECURITY_EVENTS_RETENTION_DAYS", 90)
    monkeypatch.setattr(lifespan, "SECURITY_EVENT_PURGE_BATCH", 5)
    db.add_all([_event("old", days=91 + i) for i in range(old)] + [_event("recent", days=89)])
    db.commit()
    commits = []
    original = db.commit
    monkeypatch.setattr(db, "commit", lambda: commits.append(1) or original())

    assert lifespan.purge_old_security_events(db) == old

    assert _kept(db) == ["recent"]
    assert len(commits) == batches


def test_events_of_one_moment_do_not_stall_the_purge(db, monkeypatch):
    monkeypatch.setattr(settings, "SECURITY_EVENTS_RETENTION_DAYS", 90)
    monkeypatch.setattr(lifespan, "SECURITY_EVENT_PURGE_BATCH", 2)
    db.add_all([_event("old", days=100) for _ in range(7)])
    db.commit()
    assert lifespan.purge_old_security_events(db) == 7


def test_the_hourly_pass_purges(db, monkeypatch):
    monkeypatch.setattr(settings, "SECURITY_EVENTS_RETENTION_DAYS", 30)
    db.add_all([_event("old", days=31), _event("recent", days=1)])
    db.commit()
    lifespan._run_housekeeping_pass(db)
    assert _kept(db) == ["recent"]
