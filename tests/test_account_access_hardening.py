"""Ways into an account, and ways of being kept out of one: checkboxes, stale API keys,
reset requests, login limits, and links or half-finished logins that must end with a change.
"""

import datetime
import logging
import re
import threading
import time

import pyotp
import pytest
from fastapi.testclient import TestClient

from app import crud, dependencies, security
from app.database import Base, SessionLocal, engine
from app.main import app
from app.models import api as models_api
from app.models import db as models_db
from app.routers.ui import webauthn as ui_webauthn
from app.security_events import SecurityEventType, security_event_logger
from app.security_manager import SecurityManager, security_manager
from app.utils.crypto import encrypt_data

PASSWORD = "CorrectHorse1!Battery"
NEW_PASSWORD = "AnotherHorse2!Staple"
TOTP_SECRET = "JBSWY3DPEHPK3PXP"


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


def _reset_limits():
    security_manager.blocked_ips.clear()
    security_manager.failed_attempts.clear()
    security_manager._blocked_usernames.clear()
    security_manager._username_failures.clear()
    security_manager._counted_unknown_keys.clear()
    security_manager._reset_requests_per_ip.clear()
    security_manager._reset_mails_per_account.clear()


@pytest.fixture(autouse=True)
def _clean(db):
    for model in (
        models_db.WebAuthnCredential, models_db.Vehicle, models_db.ApiKey, models_db.AutoProvisionProfile,
        models_db.SecurityEvent, models_db.SecurityFailure, models_db.BlockedIP, models_db.User,
    ):
        db.query(model).delete()
    db.commit()
    _reset_limits()
    yield
    _reset_limits()


@pytest.fixture
def mails(monkeypatch):
    """(address, link) of every reset mail handed to the queue."""
    from app import notifications
    sent = []
    monkeypatch.setattr(
        notifications, "send_password_reset_email",
        lambda address, name, locale, link: sent.append((address, link)),
    )
    return sent


def _client(ip="10.0.0.1"):
    return TestClient(app, base_url="https://testserver", client=(ip, 1), follow_redirects=False)


def _make_user(db, username="alice", **fields):
    fields.setdefault("email", f"{username}@example.com")
    fields.setdefault("is_active", True)
    fields.setdefault("is_admin", False)
    fields.setdefault("is_totp_enabled", False)
    user = models_db.User(username=username, hashed_password=security.get_password_hash(PASSWORD), **fields)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _make_totp_user(db, secret=TOTP_SECRET):
    return _make_user(db, is_totp_enabled=True, encrypted_totp_secret=encrypt_data(secret), totp_key_version=1)


def _csrf(client, path="/login"):
    response = client.get(path)
    token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', response.text)
    assert token is not None, (response.status_code, response.headers.get("location"))
    return token.group(1)


def _login(client, username="alice", password=PASSWORD):
    return client.post("/login", data={"username": username, "password": password, "csrf_token": _csrf(client)})


def _logged_in(client):
    return client.get("/profile").status_code == 200


def _ask_for_reset(client, email):
    response = client.post(
        "/forgot-password", data={"email": email, "csrf_token": _csrf(client, "/forgot-password")})
    assert response.status_code == 200
    return response


def _reset_password(client, link, password=NEW_PASSWORD):
    path = link[link.index("/reset-password/"):]
    return client.post(path, data={
        "new_password": password, "confirm_password": password, "csrf_token": _csrf(client, path)})


# ---------------------------------------------------------------------------
# 1. A browser does not send an unticked (or a disabled) checkbox
# ---------------------------------------------------------------------------

@pytest.fixture
def admin(db):
    user = _make_user(db, "root", is_admin=True)
    client = _client()
    _login(client, "root")
    return client, user


def _user_form(client, path, **fields):
    return {"username": "bob", "email": "bob@example.com", "timezone": "UTC",
            "csrf_token": _csrf(client, path), **fields}


def test_an_unticked_active_box_deactivates_the_account(db, admin):
    client, _ = admin
    bob = _make_user(db, "bob")
    path = f"/users/{bob.id}/edit"
    assert "success_message" in client.post(path, data=_user_form(client, path)).headers["location"]
    db.refresh(bob)
    assert bob.is_active is False


def test_editing_a_deactivated_account_leaves_it_deactivated(db, admin):
    client, _ = admin
    bob = _make_user(db, "bob", is_active=False)
    path = f"/users/{bob.id}/edit"
    client.post(path, data=_user_form(client, path, full_name="Bob"))
    db.refresh(bob)
    assert (bob.full_name, bob.is_active) == ("Bob", False)
    client.post(path, data=_user_form(client, path, is_active="true"))
    db.refresh(bob)
    assert bob.is_active is True


def test_an_account_can_be_added_inactive(db, admin):
    client, _ = admin
    path = "/users/add"
    client.post(path, data=_user_form(client, path, password=PASSWORD))
    assert crud.user.get_user_by_username(db, "bob").is_active is False


@pytest.mark.parametrize("another_admin", [False, True])
def test_an_admin_can_edit_their_own_account(db, admin, another_admin):
    """Both boxes are disabled on it and therefore missing; that is not a demotion."""
    client, root = admin
    if another_admin:
        _make_user(db, "second", is_admin=True)
    path = f"/users/{root.id}/edit"
    data = _user_form(client, path, username="root", email="root@example.com", full_name="Root")
    assert "success_message" in client.post(path, data=data).headers["location"]
    db.refresh(root)
    assert (root.full_name, root.is_admin, root.is_active) == ("Root", True, True)


@pytest.mark.parametrize("ticked", [False, True])
def test_a_provisioning_profile_can_be_added_inactive(db, admin, ticked):
    client, _ = admin
    path = "/admin/autoprovision/add"
    response = client.post(path, data={
        "ap_key": "AP-KEY-1234567", "target_vehicle_id": "CAR1", "target_server_password": "a" * 16,
        "csrf_token": _csrf(client, path), **({"is_active": "true"} if ticked else {})})
    assert "success_message" in response.headers["location"], response.headers["location"]
    assert db.query(models_db.AutoProvisionProfile).one().is_active is ticked


# ---------------------------------------------------------------------------
# 3. The same unknown API key again is a stale client, not a guess
# ---------------------------------------------------------------------------

def _api(client, key):
    return client.get("/api/v1/vehicles", headers={"X-API-Key": key}).status_code


def test_a_client_polling_with_a_revoked_key_does_not_block_its_address(db):
    user = _make_user(db)
    _, key = crud.apikey.create_api_key(db, user.id, "device-phone", purpose=crud.apikey.KeyPurpose.DEVICE)
    client = _client()
    assert _api(client, key) == 200
    crud.user.update_user(db, user, models_api.UserUpdate(password=NEW_PASSWORD))  # deletes the key's row
    assert [_api(client, key) for _ in range(15)] == [401] * 15
    assert client.get("/login").status_code == 200


def test_every_different_unknown_key_still_counts(db):
    client = _client()
    limit = security_manager.thresholds["apikey"]
    assert [_api(client, f"guess-{i}") for i in range(limit)] == [401] * limit
    assert _api(client, "one-more") == 429


def test_the_unknown_key_table_only_errs_towards_counting(monkeypatch):
    manager = SecurityManager()
    counted = []
    monkeypatch.setattr(manager, "record_failure", lambda ip, auth_type: counted.append(ip))
    manager.max_unknown_keys = 3
    manager.record_unknown_api_key("10.0.0.1", "stale")
    manager.record_unknown_api_key("10.0.0.1", "stale")
    manager.record_unknown_api_key("10.0.0.2", "stale")  # another address answers for itself
    assert counted == ["10.0.0.1", "10.0.0.2"]
    for i in range(5):
        manager.record_unknown_api_key("10.0.0.3", f"flood-{i}")
    assert len(manager._counted_unknown_keys) == 3
    assert len(counted) == 7, "a flood must not get its own keys in for free"
    manager.record_unknown_api_key("10.0.0.1", "stale")
    assert len(counted) == 8, "pushed out by the flood, it counts again"


def test_an_unknown_key_counts_again_after_a_silence(monkeypatch):
    manager = SecurityManager()
    counted = []
    monkeypatch.setattr(manager, "record_failure", lambda ip, auth_type: counted.append(ip))
    manager.record_unknown_api_key("10.0.0.1", "stale")
    manager._counted_unknown_keys[("10.0.0.1", "stale")] -= manager.unknown_key_ttl + 1
    manager.record_unknown_api_key("10.0.0.1", "stale")
    assert len(counted) == 2
    manager._counted_unknown_keys[("10.0.0.1", "stale")] -= manager.unknown_key_ttl + 1
    manager.sweep_stale_username_entries()
    assert not manager._counted_unknown_keys


# ---------------------------------------------------------------------------
# 4 and 6. Asking for the reset mail
# ---------------------------------------------------------------------------

def test_a_reset_after_mistyped_passwords_does_not_block_the_visitor(db, mails):
    _make_user(db)
    client = _client()
    for _ in range(4):
        _login(client, password="wrong")
    _ask_for_reset(client, "alice@example.com")
    assert len(mails) == 1
    assert _reset_password(client, mails[0][1]).status_code == 200
    _login(client, password=NEW_PASSWORD)
    assert _logged_in(client)


def test_one_mailbox_is_not_filled_and_the_last_link_keeps_working(db, mails):
    _make_user(db)
    for i in range(6):  # from different addresses, so only the account's limit can see it
        _ask_for_reset(_client(f"10.0.1.{i}"), "alice@example.com")
    assert len(mails) == security_manager._reset_mails_per_account.limit
    assert _reset_password(_client(), mails[-1][1]).status_code == 200
    _login(client := _client(), password=NEW_PASSWORD)
    assert _logged_in(client)


def test_one_address_cannot_have_mails_sent_to_everyone(db, mails):
    limit = security_manager._reset_requests_per_ip.limit
    for i in range(limit + 3):
        _make_user(db, f"user{i}")
    client = _client()
    for i in range(limit + 3):
        _ask_for_reset(client, f"user{i}@example.com")
    assert len(mails) == limit
    assert client.get("/login").status_code == 200, "past the limit no mail is sent; nobody is blocked"


def test_a_sliding_window_is_bounded_and_forgets():
    window = SecurityManager()._reset_mails_per_account
    window._max_keys = 2
    assert [window.allow("a") for _ in range(window.limit + 1)] == [True] * window.limit + [False]
    window.allow("b")
    window.allow("c")
    assert set(window._events) == {"b", "c"}
    window._events["b"] = [time.time() - window.window - 1]
    window.sweep()
    assert set(window._events) == {"c"}


@pytest.mark.parametrize("typed", ["John.Doe@example.com", "john.doe@example.com", " JOHN.DOE@Example.com "])
def test_the_reset_mail_finds_the_address_in_any_case(db, mails, typed):
    _make_user(db, "john", email="John.Doe@example.com")
    _ask_for_reset(_client(), typed)
    assert [address for address, _ in mails] == ["John.Doe@example.com"]


def test_accounts_that_differ_only_in_case_are_not_confused(db, mails):
    _make_user(db, "john", email="John@example.com")
    _make_user(db, "other", email="john@example.com")
    client = _client()
    _ask_for_reset(client, "JOHN@example.com")
    assert mails == [], "it names neither of them"
    _ask_for_reset(client, "John@example.com")
    _ask_for_reset(client, "john@example.com")
    assert [address for address, _ in mails] == ["John@example.com", "john@example.com"]


def test_a_deactivated_account_gets_no_reset_mail(db, mails):
    _make_user(db, "john", email="John@example.com", is_active=False)
    for typed in ("John@example.com", "john@example.com"):
        _ask_for_reset(_client(), typed)
    assert mails == []


def test_no_second_account_for_the_same_address_in_another_case(db, admin):
    client, _ = admin
    john = _make_user(db, "john", email="John@example.com")
    path = "/users/add"
    client.post(path, data=_user_form(client, path, email="john@example.com", password=PASSWORD))
    assert crud.user.get_user_by_username(db, "bob") is None
    # The owner of the address may change its spelling.
    path = f"/users/{john.id}/edit"
    data = _user_form(client, path, username="john", email="john@example.com", is_active="true")
    assert "success_message" in client.post(path, data=data).headers["location"]


def test_a_typo_in_the_registration_form_is_no_failed_login(db, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "ALLOW_USER_REGISTRATION", True)
    client = _client()
    for _ in range(6):
        response = client.post("/register", data={
            "username": "newbie", "email": "newbie@example.com", "password": PASSWORD,
            "confirm_password": "something else", "csrf_token": _csrf(client, "/register")})
        assert response.status_code == 200
    assert client.get("/login").status_code == 200
    assert db.query(models_db.SecurityFailure).count() == 0


def test_a_new_password_against_the_policy_is_no_failed_login(db):
    _make_user(db)
    client = _client()
    _login(client)
    for _ in range(6):
        response = client.post("/profile/change-password", data={
            "current_password": PASSWORD, "new_password": "short", "confirm_new_password": "short",
            "csrf_token": _csrf(client, "/profile")})
        assert response.status_code == 303
    assert db.query(models_db.SecurityFailure).count() == 0


# ---------------------------------------------------------------------------
# 5. One slow guesser must not lock the account
# ---------------------------------------------------------------------------

def _fail_slowly(db, ip, username, times):
    """Failed logins four a minute, as the per-minute limit never sees them."""
    for _ in range(times):
        if security_manager.is_blocked(ip):
            return
        security_manager.record_failure(ip, "login", username=username)
        security_manager.failed_attempts.clear()
        security_manager._username_failures.clear()
        for row in db.query(models_db.SecurityFailure).all():
            row.created_at -= datetime.timedelta(seconds=16)
        db.commit()


def test_a_slow_guesser_is_blocked_before_the_account_is(db):
    _make_user(db)
    _fail_slowly(db, "10.6.6.6", "Alice", 40)
    assert security_manager.is_blocked("10.6.6.6")
    assert not security_manager.is_username_blocked("alice")
    client = _client()
    _login(client)
    assert _logged_in(client)


def test_a_slow_guesser_is_let_go_sooner_than_a_fast_one(db):
    """The address may be a whole carrier's, so the block is as long as the window it guards."""
    _fail_slowly(db, "10.6.6.6", "alice", 40)
    left = security_manager.blocked_ips["10.6.6.6"] - time.time()
    assert left <= security_manager.slow_login_block_minutes * 60 < security_manager.block_duration_minutes * 60


def test_customers_behind_one_address_do_not_add_up(db):
    """Carrier NAT: several people mistyping their own passwords are not one attacker."""
    for i in range(6):
        _fail_slowly(db, "10.6.6.6", f"customer{i}", 4)
    assert not security_manager.is_blocked("10.6.6.6")


def test_the_slow_limit_fires_before_the_account_limit():
    manager = SecurityManager()
    assert manager.slow_login_threshold < manager._username_failure_thresholds["login"]
    # Any shorter, and failures that still count towards the account escape this limit.
    assert manager.slow_login_window >= manager._username_block_duration_minutes * 60


def test_a_completed_reset_ends_the_lockout(db, mails):
    _make_user(db)
    for i in range(security_manager._username_failure_thresholds["login"]):
        security_manager.record_failure(f"10.7.0.{i}", "login", username="Alice")
    assert security_manager.is_username_blocked("alice")
    client = _client()
    _ask_for_reset(client, "alice@example.com")
    _reset_password(client, mails[0][1])
    _login(client, password=NEW_PASSWORD)
    assert _logged_in(client)


def test_a_reset_does_not_refill_the_totp_budget(db):
    alice = _make_user(db)
    for i in range(security_manager._username_failure_thresholds["totp"]):
        security_manager.record_failure(f"10.7.0.{i}", "totp", username="alice")
    crud.user.reset_user_password(db, alice, NEW_PASSWORD)
    assert security_manager.is_username_blocked("alice")


# ---------------------------------------------------------------------------
# 7 and 10. Links and half-finished logins that outlived the change
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("change", [{"password": NEW_PASSWORD}, {"email": "new@example.com"}])
def test_a_mailed_reset_link_dies_with_the_password_or_the_address(db, change):
    alice = _make_user(db)
    token = crud.user.set_password_reset_token(db, alice)
    crud.user.update_user(db, alice, models_api.UserUpdate(full_name="Alice"))
    assert crud.user.get_user_by_password_reset_token(db, token), "an unrelated edit leaves it"
    crud.user.update_user(db, alice, models_api.UserUpdate(**change))
    assert crud.user.get_user_by_password_reset_token(db, token) is None


def test_a_verification_link_does_not_undo_a_deactivation(db):
    alice = _make_user(db)
    token = crud.user.set_user_verification_token(db, alice)
    crud.user.update_user(db, alice, models_api.UserUpdate(full_name="Alice", is_active=False))
    assert crud.user.get_user_by_verification_token(db, token), "still unverified: the link must keep working"
    crud.user.update_user(db, alice, models_api.UserUpdate(is_active=True))
    crud.user.update_user(db, alice, models_api.UserUpdate(is_active=False))
    _client().get(f"/verify/{token}")
    db.refresh(alice)
    assert alice.is_active is False
    # …and the account is no expired registration, which the housekeeping would delete.
    assert alice.email_verification_token is None


@pytest.mark.parametrize("password_changed", [False, True])
def test_a_password_change_ends_a_login_waiting_for_its_second_factor(db, password_changed):
    secret = pyotp.random_base32()
    alice = _make_totp_user(db, secret)
    client = _client()
    assert _login(client).headers["location"].endswith("/login/totp")
    csrf = _csrf(client, "/login/totp")
    if password_changed:
        crud.user.update_user(db, alice, models_api.UserUpdate(password=NEW_PASSWORD))
    client.post("/login/totp", data={"totp_code": pyotp.TOTP(secret).now(), "csrf_token": csrf})
    assert _logged_in(client) is not password_changed


# ---------------------------------------------------------------------------
# 8. The API key lookup runs beside the event loop and seldom writes
# ---------------------------------------------------------------------------

def test_the_key_lookup_leaves_the_event_loop(db, monkeypatch):
    user = _make_user(db)
    _, key = crud.apikey.create_api_key(db, user.id, "script")
    threads = {}
    lookup, client_ip = crud.apikey.get_api_key_by_raw_key, dependencies.get_client_ip

    def _lookup(*args):
        threads["lookup"] = threading.get_ident()
        return lookup(*args)

    async def _ip(request: dependencies.Request):
        threads["loop"] = threading.get_ident()
        return await client_ip(request)

    monkeypatch.setattr(crud.apikey, "get_api_key_by_raw_key", _lookup)
    app.dependency_overrides[dependencies.get_client_ip] = _ip
    try:
        assert _api(_client(), key) == 200
    finally:
        app.dependency_overrides.pop(dependencies.get_client_ip)
    assert threads["lookup"] != threads["loop"]


def test_last_used_is_written_once_a_minute_and_the_expiry_still_slides(db):
    user = _make_user(db)
    key, _ = crud.apikey.create_api_key(db, user.id, "device-phone", purpose=crud.apikey.KeyPurpose.DEVICE,
                                        expires_delta=datetime.timedelta(days=5))
    crud.apikey.update_api_key_last_used(db, key)
    first = key.last_used_at
    crud.apikey.update_api_key_last_used(db, key)
    assert key.last_used_at == first
    key.last_used_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    key.expires_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=5)
    db.commit()
    crud.apikey.update_api_key_last_used(db, key)
    assert key.last_used_at >= first
    assert key.expires_at.replace(tzinfo=datetime.timezone.utc) > \
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=100)


# ---------------------------------------------------------------------------
# 9. One TOTP code, one spelling
# ---------------------------------------------------------------------------

def test_a_spent_code_is_not_accepted_in_other_digits():
    secret = pyotp.random_base32()  # its own: a code spent by another test is spent
    code = pyotp.TOTP(secret).now()
    full_width = "".join(chr(ord(c) + 0xFEE0) for c in code)
    for spelling in (full_width, full_width[0] + code[1:], code + "\n", f" {code}"[:6], "", None):
        assert not security.verify_totp_code(secret, spelling), repr(spelling)
    assert security.verify_totp_code(secret, code)
    assert not security.verify_totp_code(secret, code)


# ---------------------------------------------------------------------------
# 11. A URL or a form field is no traceback
# ---------------------------------------------------------------------------

def test_a_deactivated_account_reaches_the_login_page(db):
    alice = _make_user(db)
    client = _client()
    _login(client)
    crud.user.update_user(db, alice, models_api.UserUpdate(is_active=False))
    assert client.get("/dashboard").status_code == 307
    assert client.get("/login").status_code == 200


@pytest.mark.parametrize("page", ["/login/totp", "/profile/login/webauthn"])
def test_the_second_factor_page_of_a_deleted_account_goes_to_the_login(db, page):
    alice = _make_totp_user(db)
    client = _client()
    _login(client)
    crud.user.delete_user(db, alice.id)
    response = client.get(page)
    assert response.status_code == 303
    assert response.headers["location"].endswith("/login")


@pytest.mark.parametrize("days", ["99999999999", "3650000"])
def test_an_absurd_key_expiry_is_a_message(db, days):
    _make_user(db)
    client = _client()
    _login(client)
    response = client.post("/profile/apikeys/create", data={
        "key_name": "k", "expires_in_days": days, "csrf_token": _csrf(client, "/profile")})
    assert "error_message" in response.headers["location"]


@pytest.mark.parametrize("method, path", [
    ("POST", "/profile/apikeys/{}/delete"),
    ("GET", "/profile/config-backups/{}/download"),
    ("POST", "/profile/config-backups/{}/delete"),
    ("POST", "/profile/webauthn/delete/{}"),
    ("GET", "/users/{}/edit"),
    ("POST", "/users/{}/edit"),
    ("POST", "/users/{}/delete"),
    ("GET", "/admin/autoprovision/{}/edit"),
    ("POST", "/admin/autoprovision/{}/edit"),
    ("POST", "/admin/autoprovision/{}/delete"),
])
def test_an_id_past_the_column_is_refused_before_the_database(admin, method, path):
    client, _ = admin
    response = client.request(
        method, path.format(2**70), data={"csrf_token": _csrf(client, "/profile")} if method == "POST" else None)
    assert response.status_code == 422, (response.status_code, response.headers.get("location"))
    assert "path" in response.text


# ---------------------------------------------------------------------------
# 12. A username is not a log line
# ---------------------------------------------------------------------------

def test_a_line_break_in_a_username_forges_no_log_line(db, caplog):
    forged = "x\x00\nCRITICAL root: forged\u2028\x1b[31m"
    client = _client()
    with caplog.at_level(logging.DEBUG):
        for i in range(security_manager._username_failure_thresholds["login"]):
            security_manager.record_failure(f"10.7.0.{i}", "login", username=forged)
        _login(client, forged)
        security_event_logger.log_event(
            db=db, event_type=SecurityEventType.LOGIN_FAILED, username=forged + "y" * 500, details={"reason": forged})
    lines = [r.getMessage() for r in caplog.records if r.name.startswith("app") and "forged" in r.getMessage()]
    assert len(lines) >= 3
    for line in lines:
        assert line.isprintable(), repr(line)
        assert len(line) < 500
    assert max(len(e.username or "") for e in db.query(models_db.SecurityEvent).all()) <= 50


def test_a_nul_in_a_username_is_an_ordinary_failed_login(db, mails):
    """PostgreSQL refuses it in every query: a 500 per request, and the attempt uncounted."""
    client = _client()
    assert _login(client, "ali\x00ce").status_code == 303
    _ask_for_reset(client, "ali\x00ce@example.com")
    names = [row.username for model in (models_db.SecurityFailure, models_db.SecurityEvent)
             for row in db.query(model).all()]
    assert names == ["ali\ufffdce"] * 2


# ---------------------------------------------------------------------------
# A passkey as second factor is a second factor
# ---------------------------------------------------------------------------

def _register_key(client, monkeypatch, usage_mode):
    monkeypatch.setattr(ui_webauthn.webauthn_helper, "verify_registration_response", lambda **_: {
        "credential_id": "ab12", "credential_public_key": "cd34", "sign_count": 0})
    body = {"credential_name": "Key", "usage_mode": usage_mode, "csrf_token": _csrf(client, "/profile")}
    assert client.post("/profile/webauthn/register/begin", json=body).status_code == 200
    response = client.post("/profile/webauthn/register/complete", json={**body, "credential": {}})
    assert response.status_code == 200, response.text


@pytest.mark.parametrize("usage_mode, ends_others", [("2fa", True), ("passwordless", False)])
def test_a_security_key_as_second_factor_ends_the_other_sessions(db, monkeypatch, usage_mode, ends_others):
    alice = _make_user(db)
    mine, theirs = _client(), _client()
    _login(mine)
    _login(theirs)
    _register_key(mine, monkeypatch, usage_mode)
    assert _logged_in(mine), "the acting session is re-issued"
    assert _logged_in(theirs) is not ends_others

    # A cookie of the present version, as another session would hold it.
    db.refresh(alice)
    version = alice.token_version or 0
    key = db.query(models_db.WebAuthnCredential).one()
    response = mine.post(f"/profile/webauthn/delete/{key.id}", data={"csrf_token": _csrf(mine, "/profile")})
    assert response.status_code == 303
    assert _logged_in(mine)
    db.refresh(alice)
    assert (alice.token_version or 0) == version + (1 if ends_others else 0)


def test_the_map_popup_is_built_from_text():
    """Leaflet puts a string popup into innerHTML, and the name is whatever the owner typed."""
    from pathlib import Path
    template = Path("app/templates/vehicle_detail.html")
    source = (Path(__file__).resolve().parent.parent / template).read_text(encoding="utf-8")
    assert not re.search(r"bindPopup\(\s*\{\{", source)
    assert re.search(r"popup\.textContent = \{\{ \(vehicle\.vehicle_name", source)
