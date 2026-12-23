"""A source that is down is asked once in a while, not on every page load.
"""

import time

import pytest

from app.database import Base, SessionLocal, engine
from app.services import disposable_email_service as module
from app.services.disposable_email_service import (
    DisposableEmailConfig,
    DisposableEmailListUnavailable,
    DisposableEmailService,
)


@pytest.fixture
def service(monkeypatch, tmp_path):
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr(module, "REMOTE_CACHE_PATH", tmp_path / "list.txt")
    service = DisposableEmailService()
    service.fetches = 0
    service.answer = None

    def _fetch(db, config):
        service.fetches += 1
        if service.answer is None:
            raise DisposableEmailListUnavailable("source down")
        return service.answer

    monkeypatch.setattr(service, "_fetch_remote_domains", _fetch)
    return service


def _load(service, signature="settings-1"):
    return service._reload_if_needed(None, DisposableEmailConfig(), signature)[1]


def test_a_failed_download_is_not_repeated_at_once(service):
    for _ in range(5):
        with pytest.raises(DisposableEmailListUnavailable):
            _load(service)
    assert service.fetches == 1


def test_the_known_list_stays_in_use_meanwhile(service):
    service._cached_domains = {"mailinator.com"}
    assert [_load(service) for _ in range(5)] == [{"mailinator.com"}] * 5
    assert service.fetches == 1


def test_it_is_tried_again_later_and_after_saved_settings(service, monkeypatch):
    with pytest.raises(DisposableEmailListUnavailable):
        _load(service)
    with pytest.raises(DisposableEmailListUnavailable):
        _load(service, "settings-2")
    assert service.fetches == 2
    service.answer = {"mailinator.com"}
    now = time.monotonic()
    monkeypatch.setattr(module.time, "monotonic", lambda: now + module._REMOTE_RETRY_AFTER_SECONDS + 1)
    assert _load(service, "settings-2") == {"mailinator.com"}
    assert service.fetches == 3 and service._remote_backoff is None


def test_the_dashboard_state_does_not_wait_for_a_dead_source(service):
    db = SessionLocal()
    try:
        for _ in range(3):
            service.get_state(db)
    finally:
        db.close()
    assert service.fetches == 1
