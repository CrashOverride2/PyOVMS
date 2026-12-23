from sqlalchemy.orm import Session
from sqlalchemy import func
import datetime
import logging
from typing import Optional, List

from app.models import db as models_db
from app.models import api as models_api
from app import security
from app.config import settings
from app.security_manager import security_manager
from app.services.mqtt_sync_worker import mqtt_sync_worker
from app.services.mqtt_retained_purge import DISCOVERY_SEGMENT, retained_purge
from app.utils import mqtt_topic_auth
from app.crud.vehicle import delete_recorded_data
from app.services import vehicle_state
from app.websocket_manager import manager as websocket_manager, vehicle_topic

logger = logging.getLogger(__name__)


def _end_browser_sessions(user_id: int, vehicle_ids=()) -> None:
    """
    Close the account's open WebSockets in this worker — and withdraw the topics of
    the vehicles named, when they go with the account.

    A socket is authenticated once, at its handshake, and never reads the cookie
    again. So everything below that ends every *page* session of an account — the
    token_version bump on a password change or reset and on a change to the second
    factor, an admin deactivating the account or revoking its admin rights, the
    deletion of the account — left that account's open tabs streaming live data and
    notifications, and an admin's log stream running, until the token's own expiry.
    A password reset is what someone does *after* losing control of the account, and
    the attacker's tab was the one that stayed open. Same shape as the broker resync
    in update_user(): a revocation that does not reach the in-memory state is not
    one. Fire-and-forget on the event loop, a no-op without one (tests, shutdown);
    called after the commit, so a reconnect sees the new state and is refused.
    """
    websocket_manager.disconnect_user_threadsafe(user_id)
    for vehicle_id in vehicle_ids:
        websocket_manager.drop_topic_threadsafe(vehicle_topic(vehicle_id))

def get_user_by_id(db: Session, user_id: int) -> Optional[models_db.User]:
    return db.query(models_db.User).filter(models_db.User.id == user_id).first()

def get_user_by_username(db: Session, username: str) -> Optional[models_db.User]:
    return db.query(models_db.User).filter(models_db.User.username == username).first()

def get_user_by_email(db: Session, email: str) -> Optional[models_db.User]:
    return db.query(models_db.User).filter(models_db.User.email == email).first()

def is_email_registered(db: Session, email: str, exclude_user_id: Optional[int] = None) -> bool:
    """Whether another account has this address, in whatever spelling of upper and lower case."""
    query = db.query(models_db.User.id).filter(func.lower(models_db.User.email) == email.lower())
    if exclude_user_id is not None:
        query = query.filter(models_db.User.id != exclude_user_id)
    return query.first() is not None


def find_user_for_password_reset(db: Session, email: str) -> Optional[models_db.User]:
    """The active account a reset mail for this address belongs to, or None. The exact
    spelling wins; otherwise any case, but only if it names one account."""
    exact = get_user_by_email(db, email)
    if exact:
        return exact if exact.is_active else None
    matches = db.query(models_db.User).filter(
        func.lower(models_db.User.email) == email.lower(), models_db.User.is_active == True
    ).limit(2).all()
    if len(matches) > 1:
        logger.warning("Password reset: the address matches several accounts that differ only in case; none mailed.")
        return None
    return matches[0] if matches else None

def get_users(db: Session, skip: int = 0, limit: int = 100) -> List[models_db.User]:
    return db.query(models_db.User).order_by(models_db.User.username).offset(skip).limit(limit).all()

def get_non_admin_users(db: Session, skip: int = 0, limit: int = 10000) -> List[models_db.User]:
    """Retrieves all non-administrator users from the database."""
    return db.query(models_db.User).filter(models_db.User.is_admin == False).order_by(models_db.User.username).offset(skip).limit(limit).all()

def get_user_count(db: Session) -> int:
    return db.query(func.count(models_db.User.id)).scalar()

def get_active_admins(db: Session) -> List[models_db.User]:
    """Retrieves all active administrator users from the database."""
    return db.query(models_db.User).filter(models_db.User.is_admin == True, models_db.User.is_active == True).all()


def owns_vehicles(db: Session, user_id: int) -> bool:
    """Whether the account owns any vehicle. An account with vehicles cannot be made
    an admin."""
    return db.query(models_db.Vehicle.id).filter(models_db.Vehicle.owner_id == user_id).first() is not None


def is_last_active_admin(db: Session, user: models_db.User) -> bool:
    """
    Whether `user` is an active admin and no other active admin exists.

    The invariant is "this server always has at least one account that can administer
    it". Self-service account deletion has checked it since it was written
    (ui/profile.py), because that is the one path where an admin can plainly remove
    themselves. The admin-facing routes did not, on the reasoning that the actor is
    themselves an active admin and cannot demote, deactivate or delete their own
    account — so one always remains.

    That reasoning is correct today and is exactly the kind that stops being correct
    quietly: it depends on three separate self-checks in two routers staying in place.
    Asserting the invariant where it is actually about to be broken costs one query
    and does not depend on any of them.
    """
    if not (user.is_admin and user.is_active):
        return False
    return (
        db.query(func.count(models_db.User.id))
        .filter(
            models_db.User.is_admin == True,
            models_db.User.is_active == True,
            models_db.User.id != user.id,
        )
        .scalar()
    ) == 0

def create_user(db: Session, user_in: models_api.UserCreate) -> models_db.User:
    hashed_password = security.get_password_hash(user_in.password)
    db_user = models_db.User(
        username=user_in.username,
        email=user_in.email,
        full_name=user_in.full_name,
        hashed_password=hashed_password,
        is_active=user_in.is_active,
        is_admin=user_in.is_admin,
        timezone=user_in.timezone,
        created_at=datetime.datetime.now(datetime.timezone.utc),
        updated_at=datetime.datetime.now(datetime.timezone.utc)
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

def increment_token_version(db: Session, user: models_db.User) -> None:
    """Invalidate all existing JWTs for this user by bumping the version counter."""
    user.token_version = (user.token_version or 0) + 1
    user.updated_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    _end_browser_sessions(user.id)

def update_user(db: Session, user_db: models_db.User, user_in: models_api.UserUpdate) -> models_db.User:
    update_data = user_in.model_dump(exclude_unset=True)
    old_username = user_db.username
    old_is_active = user_db.is_active
    old_is_admin = user_db.is_admin
    old_email = user_db.email
    password_changed = bool(update_data.get("password"))

    if password_changed:
        hashed_password = security.get_password_hash(update_data["password"])
        user_db.hashed_password = hashed_password
        user_db.token_version = (user_db.token_version or 0) + 1

    for field, value in update_data.items():
        if field != "password":
            setattr(user_db, field, value)

    # A reset link mailed earlier must not outlive the change.
    if password_changed or user_db.email != old_email:
        user_db.password_reset_token = None
        user_db.password_reset_token_expires_at = None

    # An admin's decision settles the verification too. Only on a real change: the edit
    # form sends is_active every time.
    if user_db.is_active != old_is_active:
        user_db.email_verification_token = None
        user_db.email_verification_token_expires_at = None

    user_db.updated_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    db.refresh(user_db)

    # The token_version bump above ends every page session; a deactivation or the
    # loss of admin rights would be refused at the next page request too. The open
    # sockets learn of none of these on their own — see _end_browser_sessions().
    deactivated = old_is_active and not user_db.is_active
    demoted = old_is_admin and not user_db.is_admin
    if password_changed or deactivated or demoted:
        _end_browser_sessions(user_db.id)

    if 'username' in update_data and user_db.username != old_username:
        logger.info(f"MQTT: Username changed from '{old_username}' to '{user_db.username}'. Queueing ACL regeneration.")
        # The old name's prefixes are stale; retired before anything below can write the ACL.
        owned_vehicle_ids = [
            v.vehicle_id for v in db.query(models_db.Vehicle).filter(models_db.Vehicle.owner_id == user_db.id).all()
        ]
        # Drop the cached owner, or the purge's clears pass the owner check as live metrics.
        mqtt_topic_auth.forget(*owned_vehicle_ids)
        retained_purge.retire(old_username, owned_vehicle_ids + [DISCOVERY_SEGMENT])
        mqtt_sync_worker.mark_acl_dirty()

    # A changed password revokes the provisioned device keys, exactly as a reset does.
    #
    # reset_user_password() has done this since round 7, but every *other* way to set a
    # password runs through here: the profile page, PUT /users/me/password, and an admin
    # editing the account. Those are the first thing a person reaches for after a
    # suspected compromise — a reset link is the fallback, not the default — so leaving
    # the device keys alone here reopened N-8 on the busier path. Bumping token_version
    # above ends the browser sessions; without this the phone's key survived, and since
    # it slides its own expiry forward on every use it never lapsed on its own either.
    if password_changed:
        from app.crud import apikey as crud_apikey

        revoked = crud_apikey.revoke_device_keys_for_user(db, user_id=user_db.id)
        if revoked:
            logger.info(
                f"Password change for '{user_db.username}': revoked {revoked} device "
                f"key(s). Paired devices must sign in again."
            )

    # Activation state decides what the broker grants, so it has to reach the broker.
    # Nothing used to queue a resync here: the ACL and password files kept the old
    # state until the next restart, which meant "deactivate this account" left MQTT
    # fully open for as long as the process happened to stay up.
    if 'is_active' in update_data and user_db.is_active != old_is_active:
        state = "activated" if user_db.is_active else "deactivated"
        logger.info(
            f"MQTT: User '{user_db.username}' {state}. Queueing credential resync for "
            f"their vehicles and ACL regeneration."
        )
        _queue_broker_resync_for_user(db, user_db)
        if not user_db.is_active:
            # The V2 login refuses a deactivated owner; close what is already connected.
            vehicle_state.disconnect_v2(
                *(row.vehicle_id for row in db.query(models_db.Vehicle.vehicle_id)
                  .filter(models_db.Vehicle.owner_id == user_db.id)),
                reason="owner deactivated")

    # Admin rights decide which support grants this account's API keys reach on the broker.
    if 'is_admin' in update_data and user_db.is_admin != old_is_admin:
        mqtt_sync_worker.mark_acl_dirty()

    return user_db


def _queue_broker_resync_for_user(db: Session, user_db: models_db.User) -> None:
    """Re-derive broker credentials for every vehicle this user owns, plus the ACL."""
    owned_vehicle_ids = [
        v.vehicle_id
        for v in db.query(models_db.Vehicle).filter(models_db.Vehicle.owner_id == user_db.id).all()
    ]
    for vehicle_id in owned_vehicle_ids:
        mqtt_sync_worker.mark_vehicle_dirty(vehicle_id)
    mqtt_sync_worker.mark_acl_dirty()

def delete_user(db: Session, user_id: int) -> Optional[models_db.User]:
    db_user = get_user_by_id(db, user_id)
    if db_user:
        logger.warning(f"DELETING user '{db_user.username}' (ID: {db_user.id}). All associated data (vehicles, logs, API keys, configuration backups, command favorites) will be deleted by cascade.")

        # Note the owned vehicles before the cascade removes them: their broker
        # logins have to be revoked explicitly, an ACL rebuild alone would leave
        # the password entries behind.
        owned_vehicles = db.query(models_db.Vehicle.id, models_db.Vehicle.vehicle_id).filter(
            models_db.Vehicle.owner_id == db_user.id).all()
        owned_vehicle_ids = [v.vehicle_id for v in owned_vehicles]

        # The audit trail outlives the account, so security_events is not cascaded — but
        # it is also the one table referencing users.id with no ORM relationship behind
        # it, so nothing in the unit of work would clear the reference. Done explicitly
        # rather than left to the FK's ON DELETE SET NULL: SQLite does not enforce
        # foreign keys at all here (see the PRAGMA note in app/database.py), so relying
        # on the constraint alone would leave a dangling user_id on that backend.
        orphaned_events = db.query(models_db.SecurityEvent).filter(
            models_db.SecurityEvent.user_id == db_user.id
        ).update({models_db.SecurityEvent.user_id: None}, synchronize_session=False)
        if orphaned_events:
            logger.info(
                f"Detached {orphaned_events} security event(s) from user "
                f"'{db_user.username}'; the events themselves are kept."
            )

        username = db_user.username
        delete_recorded_data(db, [v.id for v in owned_vehicles])
        db.delete(db_user)
        db.commit()

        # The cascade bypasses delete_vehicle() and its cache invalidation.
        vehicle_state.forget(*owned_vehicle_ids, reason="account deleted")
        # Before the resync is queued, see delete_vehicle().
        retained_purge.retire(username, owned_vehicle_ids + [DISCOVERY_SEGMENT])
        for vehicle_id in owned_vehicle_ids:
            mqtt_sync_worker.mark_vehicle_dirty(vehicle_id)
        mqtt_sync_worker.mark_acl_dirty()
        # The account's own sockets, and the topics of its vehicles on anyone's
        # socket (an admin's dashboard, say) — the ids are free again from here on.
        _end_browser_sessions(user_id, owned_vehicle_ids)
    return db_user

# --- Email Verification ---
#
# Both token columns below hold a SHA-256 hash, never the value that was mailed out.
# The raw token is returned to the caller once, to build the link, and is
# unrecoverable afterwards — a database dump no longer contains a working
# account-takeover credential. Lookups hash the incoming token and compare hashes,
# which is the same shape as crud.apikey and keeps the unique index usable.
def get_user_by_verification_token(db: Session, token: str) -> Optional[models_db.User]:
    if not token:
        return None
    return db.query(models_db.User).filter(
        models_db.User.email_verification_token == security.hash_url_token(token)
    ).first()

def set_user_verification_token(db: Session, user: models_db.User) -> str:
    token = security.generate_email_verification_token()
    token_expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=settings.EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS)
    user.email_verification_token = security.hash_url_token(token)
    user.email_verification_token_expires_at = token_expiry
    user.is_active = False 
    db.commit()
    db.refresh(user)
    return token

def activate_user_and_clear_token(db: Session, user: models_db.User) -> models_db.User:
    user.is_active = True
    user.email_verification_token = None
    user.email_verification_token_expires_at = None
    user.updated_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    db.refresh(user)
    return user

def get_users_with_expired_verification(db: Session) -> List[models_db.User]:
    """Registrations whose verification link expired unused.

    The pending token is the discriminator, not is_active alone: an account an admin
    deactivated or activated has none. Accounts with vehicles are excluded.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        db.query(models_db.User)
        .filter(
            models_db.User.is_admin == False,
            models_db.User.is_active == False,
            models_db.User.email_verification_token.isnot(None),
            models_db.User.email_verification_token_expires_at.isnot(None),
            models_db.User.email_verification_token_expires_at <= now,
            ~models_db.User.vehicles.any(),
        )
        .all()
    )

# --- TOTP (2FA) ---
def enable_totp_for_user(db: Session, user: models_db.User, totp_secret: str) -> models_db.User:
    from app.utils.crypto import encrypt_data
    user.encrypted_totp_secret = encrypt_data(totp_secret)
    # Record which key the secret was encrypted with. encrypt_data() always uses
    # TOTP_ENCRYPTION_KEY, which the key manager knows as version 1. Writing it
    # explicitly means a row can never be ambiguous about its own key version —
    # NULL used to mean "probably v1", and that guess is what the rotation relied on.
    user.totp_key_version = 1
    user.is_totp_enabled = True
    # Changing the second factor invalidates every existing session. Turning 2FA on
    # or off is the action a user takes after suspecting someone else has access, and
    # without this it left every already-issued token working — there was no way to
    # log other sessions out at all.
    user.token_version = (user.token_version or 0) + 1
    user.updated_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    db.refresh(user)
    _end_browser_sessions(user.id)
    return user

def disable_totp_for_user(db: Session, user: models_db.User) -> models_db.User:
    user.encrypted_totp_secret = None
    user.totp_key_version = None
    user.is_totp_enabled = False
    # See enable_totp_for_user(): a change to the second factor ends other sessions.
    user.token_version = (user.token_version or 0) + 1
    user.updated_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    db.refresh(user)
    _end_browser_sessions(user.id)
    return user

def get_decrypted_totp_secret_for_user(user: models_db.User) -> Optional[str]:
    """
    Decrypt a user's TOTP secret using the key version their row was encrypted with.

    This must stay key-version aware. It previously called decrypt_data() directly,
    which only ever uses TOTP_ENCRYPTION_KEY (version 1) — while the admin
    "rotate TOTP keys" action re-encrypts every secret with TOTP_ENCRYPTION_KEY_V2
    and records totp_key_version=2. The result was that pressing that button locked
    every 2FA user out of the server permanently, recoverable only via direct DB
    access. This is the single decryption path used by the login flow, so the
    version lookup belongs here rather than at the call site.
    """
    if not user.encrypted_totp_secret:
        return None

    from app.totp_key_rotation import totp_key_manager

    key_version = getattr(user, "totp_key_version", None) or 1
    try:
        return totp_key_manager.decrypt_totp_secret(user.encrypted_totp_secret, key_version)
    except Exception as e:
        logger.error(
            f"Failed to decrypt TOTP secret for user {user.username} "
            f"with key version {key_version}: {e}",
            exc_info=True,
        )
        return None

# --- Password Reset ---
def get_user_by_password_reset_token(db: Session, token: str) -> Optional[models_db.User]:
    """Get a user by their password reset token. See the note above on hashing."""
    if not token:
        return None
    return db.query(models_db.User).filter(
        models_db.User.password_reset_token == security.hash_url_token(token)
    ).first()

def set_password_reset_token(db: Session, user: models_db.User) -> str:
    """
    Generate a password reset token, store its hash and return the raw token.

    The raw value exists only long enough to go into the mail; it is never written
    to the database.
    """
    token = security.generate_email_verification_token()  # Reuse the same secure token generator
    token_expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=settings.PASSWORD_RESET_TOKEN_EXPIRE_HOURS)
    user.password_reset_token = security.hash_url_token(token)
    user.password_reset_token_expires_at = token_expiry
    db.commit()
    db.refresh(user)
    return token

def clear_password_reset_token(db: Session, user: models_db.User) -> models_db.User:
    """Clear the password reset token after successful password reset."""
    user.password_reset_token = None
    user.password_reset_token_expires_at = None
    user.updated_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    db.refresh(user)
    return user

def reset_user_password(db: Session, user: models_db.User, new_password: str) -> models_db.User:
    """
    Reset a user's password, clear the reset token, and revoke every existing
    credential: JWT sessions via token_version, and the provisioned device keys.

    A reset is what someone does *after* losing control of their account, so it has
    to close every door and not just the browser one. See
    crud.apikey.revoke_device_keys_for_user() for why device keys in particular.
    """
    user.hashed_password = security.get_password_hash(new_password)
    user.password_reset_token = None
    user.password_reset_token_expires_at = None
    user.token_version = (user.token_version or 0) + 1
    user.updated_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    db.refresh(user)
    _end_browser_sessions(user.id)
    # The failures of the forgotten password must not lock out the new one.
    security_manager.clear_login_failures(user.username)

    from app.crud import apikey as crud_apikey

    revoked = crud_apikey.revoke_device_keys_for_user(db, user_id=user.id)
    if revoked:
        logger.info(
            f"Password reset for '{user.username}': revoked {revoked} device key(s). "
            f"Paired devices must sign in again."
        )

    return user


# --- Lifecycle Management ---

def record_login(db: Session, user: models_db.User) -> None:
    """Record a successful login and cancel any pending account deletion."""
    user.last_login_at = datetime.datetime.now(datetime.timezone.utc)
    user.account_deletion_reminder_sent_at = None
    db.commit()


def get_users_needing_deletion_warning(db: Session, no_login_days: int = 30) -> List[models_db.User]:
    """
    Non-admin active users with no vehicles and no login for no_login_days,
    where no deletion warning has been sent yet.
    """
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=no_login_days)
    candidates = (
        db.query(models_db.User)
        .filter(
            models_db.User.is_admin == False,
            models_db.User.is_active == True,
            models_db.User.account_deletion_reminder_sent_at.is_(None),
            ~models_db.User.vehicles.any(),
        )
        .all()
    )
    result = []
    for user in candidates:
        ref = user.last_login_at or user.created_at
        if ref:
            ref_aware = ref if ref.tzinfo else ref.replace(tzinfo=datetime.timezone.utc)
            if ref_aware <= cutoff:
                result.append(user)
    return result


def get_users_to_auto_delete(db: Session, grace_days: int = 7) -> List[models_db.User]:
    """Active non-admin users where a deletion warning was sent more than grace_days ago
    and they still have no vehicles."""
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=grace_days)
    return (
        db.query(models_db.User)
        .filter(
            models_db.User.is_active == True,
            models_db.User.is_admin == False,
            models_db.User.account_deletion_reminder_sent_at.isnot(None),
            models_db.User.account_deletion_reminder_sent_at <= cutoff,
            ~models_db.User.vehicles.any(),
        )
        .all()
    )


def clear_account_deletion_reminder(db: Session, user_id: int) -> Optional[models_db.User]:
    """Clear account_deletion_reminder_sent_at so the user is no longer marked for auto-deletion."""
    user = get_user_by_id(db, user_id)
    if user:
        user.account_deletion_reminder_sent_at = None
        db.commit()
        db.refresh(user)
    return user