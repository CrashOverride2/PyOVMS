"""Fan a single vehicle notification out to every channel the vehicle is subscribed to.

"""

import datetime
import logging
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Hashable, List, Optional, Tuple

from app import crud
from app.config import settings
from app.database import SessionLocal
from app.notifications.channels.apns import send_apns_badge_reset, send_apns_notification
from app.notifications.channels.fcm import send_fcm_badge_reset, send_fcm_notification
from app.notifications.channels.ntfy import send_ntfy_notification
from app.notifications.channels.unified_push import (
    send_unified_push_badge_reset,
    send_unified_push_notification,
)
from app.notifications.email_queue import queue_email_notification
from app.notifications.errors import InvalidPushTargetError
from app.notifications.fanout import LanePool
from app.notifications.outbound import close_all_sessions
from app.notifications.ratelimit import rate_limiter
from app.notifications.retry import MAX_SEND_ATTEMPTS, backoff_delay, database_backoff_delay, is_transient
from app.notifications.scheduler import DelayedRetryScheduler
from app.notifications.web import notify_owner_browser
from app.utils.crypto import decrypt_data
from app.utils.db_errors import is_db_unavailable, log_db_unavailable

logger = logging.getLogger(__name__)

# Ceiling on how many recipients a single notification may reach. A person's devices
# number in the handful; anything beyond this is accumulation or abuse, and each
# extra recipient is another outbound request behind one rate-limit slot.
MAX_RECIPIENTS_PER_NOTIFICATION = 20

# Caps on what a vehicle can push through this path. The title becomes a mail subject
# and an NTFY header; the body becomes a mail body and a push payload. A module that
# publishes a megabyte of text would otherwise have it copied into every channel, for
# every recipient, on every retry — and APNs and FCM reject oversized payloads anyway.
MAX_TITLE_CHARS = 200
MAX_BODY_CHARS = 4_000
MAX_HTML_BODY_CHARS = 32_000

# Workers for the per-notification fan-out. Bounded deliberately: this exists so one
# unreachable recipient does not delay the others, not to allow unlimited concurrent
# outbound requests.
#
# It was 8, sized for a pool whose workers each slept through their own retry backoff —
# which meant eight recipients could occupy the entire subsystem for fifteen seconds at
# a time. Retries are deferred now (see `_retry_scheduler`), so a worker is held only
# for the duration of one real request, and the pool can be sized for the number of
# vehicles on the server instead of for the retry budget of the slowest of them.
FANOUT_WORKERS = settings.NOTIFY_FANOUT_WORKERS

# How many of them one owner may occupy.
FANOUT_WORKERS_PER_OWNER = max(2, FANOUT_WORKERS // 8)

# Channels that talk to a host the user entered have a share of their own, so a dead
# one does not hold back the owner's phone push.
USER_HOST_CHANNELS = frozenset({"NTFY", "UnifiedPush"})


def _lane(owner: Hashable, channel: str) -> Hashable:
    return (owner, channel in USER_HOST_CHANNELS)


ALERT_ICONS = {
    'I': 'ℹ️', 'A': '⚠️', 'W': '🔔', 'E': '❌', 'F': '⚙️', 'S': '✅',
}

_pool: Optional[LanePool] = None
_pool_lock = threading.Lock()
_pool_shutdown = False


@dataclass(frozen=True)
class DispatchTarget:
    """One recipient on one channel, with everything needed to send already resolved.

    Everything here is a plain value: no ORM instance survives into the send phase, so
    nothing can trigger a lazy load against a session that has been closed.
    """
    channel: str
    sender: Callable[..., Any]
    kwargs: Dict[str, Any] = field(repr=False)
    subscription_id: Optional[int] = None
    device_id: Optional[str] = None
    # The endpoint when the plan was made; re-registering updates the row in place.
    endpoint: Optional[str] = None
    # Whether a transient failure books another attempt. False for the badge reset:
    # it is "now or never" on every channel (TTL 0), and a retry 5-60 s later could
    # arrive after a newer alert and clear that one.
    retry: bool = True


@dataclass(frozen=True)
class SendOutcome:
    """What one target did. `dead` is set only when the target is permanently gone.

    `retrying` distinguishes "failed, and that is the end of it" from "failed, and a
    later attempt is already booked". Both are `ok=False` — the notification has not
    been delivered yet either way — but only the first is worth alarming about.
    """
    channel: str
    ok: bool
    dead: Optional[Tuple[int, str, str, Optional[str]]] = None  # (id, device, reason, endpoint)
    retrying: bool = False


def _clamp(value: Optional[str], limit: int) -> Optional[str]:
    if value is None:
        return None
    if len(value) <= limit:
        return value
    return value[:limit] + "…"


def _one_line(value: str, limit: int = 120) -> str:
    """Flatten a user-controlled string for logging.

    Vehicle-supplied titles reach the log verbatim; a newline in one is enough to forge
    an additional log record.
    """
    return value.replace("\r", " ").replace("\n", " ")[:limit]


def _memoized(func: Callable[[], Any]) -> Callable[[], Any]:
    """Call `func` at most once, on first use. Not thread-shared: one plan, one thread."""
    cache: List[Any] = []

    def get() -> Any:
        if not cache:
            cache.append(func())
        return cache[0]

    return get


def _decrypt_optional(value: Optional[bytes]) -> Optional[str]:
    """Decrypt a Fernet-encrypted field, returning None if the value is empty."""
    if not value:
        return None
    try:
        return decrypt_data(value)
    except Exception:
        return None


def _get_pool() -> Optional[LanePool]:
    """The fan-out pool, or None once the application is shutting down; `_execute()` then
    runs the targets inline. Never recreated: its threads would hold the process open."""
    global _pool
    if _pool_shutdown:
        return None
    if _pool is None:
        with _pool_lock:
            if _pool_shutdown:
                return None
            if _pool is None:
                _pool = LanePool(FANOUT_WORKERS, FANOUT_WORKERS_PER_OWNER)
    return _pool


def _run_on_pool(fn: Callable[[], None]) -> None:
    """Hand a due retry to the fan-out pool. The scheduler's timer thread calls this.

    It must not block — the timer thread is the only one watching the due times, so
    anything slow here delays every other pending retry.
    """
    pool = _get_pool()
    if pool is None or not pool.submit(getattr(fn, "lane", None), fn):
        logger.warning("Dispatch pool is stopping or full; dropping a scheduled retry.")


def _schedule(delay: float, fn: Callable[[], None], lane: Hashable) -> bool:
    """Run `fn` on the fan-out pool in `delay` seconds, in `lane`."""
    fn.lane = lane  # type: ignore[attr-defined]
    return _retry_scheduler.schedule(delay, fn)


def fanout_stats() -> dict:
    """For the admin diagnostics endpoint; empty before the first send."""
    pool = _pool
    return pool.stats() if pool is not None else {}


# Where a failed send waits for its next attempt. Deliberately module-level and shared:
# what it holds is timers, not threads, so one is enough for the whole server.
_retry_scheduler = DelayedRetryScheduler("ovms-push-retry", _run_on_pool)


def shutdown_dispatch_pool(wait: bool = True) -> None:
    """Stop the retry scheduler and the fan-out pool. Called on application shutdown.

    One-way: neither is recreated afterwards. Blocking, so call it off the event loop —
    `wait=True` sits out whatever the in-flight sends still owe.

    The scheduler goes first. It is a *producer* for the pool, so stopping the pool
    while timers are still firing would mean retries submitted into a pool that is
    already closing.
    """
    global _pool, _pool_shutdown
    _retry_scheduler.shutdown()
    with _pool_lock:
        _pool_shutdown = True
        pool, _pool = _pool, None
    if pool is not None:
        pool.shutdown(wait=wait)
    # Only now that no worker can be mid-request is it safe to close the sockets they
    # were pooling.
    close_all_sessions()


def build_dispatch_plan(
    db,
    vehicle_db,
    *,
    icon_title: str,
    message_plain: str,
    message_html: Optional[str],
    ntfy_priority: int,
    ntfy_tags: Optional[List[str]],
    push_data_payload: Dict[str, str],
    badge_count,
) -> List[DispatchTarget]:
    """Resolve a vehicle's subscriptions into a flat list of ready-to-run sends.

    Runs entirely inside the caller's session and must not perform any network I/O:
    that separation is what lets the session be closed before anything blocks.

    `badge_count` may be an int or a zero-argument callable. The callable form exists
    because incrementing the badge is a side effect and only the channels that carry a
    badge should be able to trigger it — a vehicle with no push targets at all must not
    have its badge counted up by a notification nobody receives.
    """
    vehicle_id = vehicle_db.vehicle_id

    # One more than the cap, so "there were more than we will deliver to" is still
    # visible without a second COUNT query.
    all_subs = crud.push_subscription.get_subscriptions_for_vehicle(
        db, vehicle_db.id, limit=MAX_RECIPIENTS_PER_NOTIFICATION + 1, confirmed_only=True
    )

    # Cap the fan-out per notification.
    #
    # The rate limit above is keyed on vehicle_id alone: one permitted
    # notification then fans out to however many subscriptions exist, each an
    # outbound SMTP/HTTP request. Accumulating device registrations therefore
    # multiplied what a single allowed notification costs, with no ceiling.
    #
    # The ordering and the cut are the database's job: sorting the full set in Python
    # meant loading every row a vehicle had ever accumulated on every notification.
    if len(all_subs) > MAX_RECIPIENTS_PER_NOTIFICATION:
        logger.warning(
            f"Vehicle {vehicle_id} has more than {MAX_RECIPIENTS_PER_NOTIFICATION} push "
            f"subscriptions; delivering to the {MAX_RECIPIENTS_PER_NOTIFICATION} most "
            f"recently registered and skipping the rest."
        )
        all_subs = all_subs[:MAX_RECIPIENTS_PER_NOTIFICATION]

    badge = badge_count if callable(badge_count) else (lambda: badge_count)

    ntfy_subs = [s for s in all_subs if s.push_type == 'ntfy']
    email_subs = [s for s in all_subs if s.push_type == 'email']
    fcm_subs = [s for s in all_subs if s.push_type == 'fcm']
    apns_subs = [s for s in all_subs if s.push_type == 'apns']
    up_subs = [s for s in all_subs if s.push_type == 'up']

    targets: List[DispatchTarget] = []

    def add(channel, sender, sub=None, **kwargs):
        targets.append(DispatchTarget(
            channel=channel,
            sender=sender,
            kwargs=kwargs,
            subscription_id=getattr(sub, "id", None),
            device_id=getattr(sub, "device_id", None),
            endpoint=getattr(sub, "endpoint", None),
        ))

    # --- NTFY ---------------------------------------------------------------
    if ntfy_subs:
        for sub in ntfy_subs:
            add(
                "NTFY", send_ntfy_notification, sub,
                topic=sub.endpoint,
                title=icon_title,
                message=message_plain,
                priority=ntfy_priority,
                tags=ntfy_tags,
                server_url=sub.ntfy_server_url,
                auth_method=sub.ntfy_auth_method,
                auth_token=_decrypt_optional(sub.ntfy_auth_token),
                auth_user=sub.ntfy_auth_user,
                auth_password=_decrypt_optional(sub.ntfy_auth_password),
                auth_query_param_name=sub.ntfy_auth_query_param_name,
            )

    # --- Email --------------------------------------------------------------
    #
    # The only channel that does not talk to the far end from the fan-out: mail goes on
    # the queue and a mail worker delivers it. The target still exists so that the cap
    # and the logging stay identical across channels — it just returns as soon as the
    # message is accepted.
    if email_subs:
        for sub in email_subs:
            add(
                "Email", queue_email_notification, sub,
                recipient_email=sub.endpoint,
                subject=icon_title,
                body_text=message_plain,
                body_html=message_html,
            )

    # --- FCM ----------------------------------------------------------------
    if fcm_subs:
        for sub in fcm_subs:
            add(
                "FCM", send_fcm_notification, sub,
                device_token=sub.endpoint,
                title=icon_title,
                body=message_plain,
                data=push_data_payload,
                is_apns_token=False,
                badge=badge(),
            )

    # --- APNs (directly, or tunnelled through FCM) --------------------------
    apns_via_fcm = (settings.APNS_DELIVERY_METHOD or "apns").lower() == 'fcm'
    if apns_subs:
        for sub in apns_subs:
            if apns_via_fcm:
                add(
                    "APNs/FCM", send_fcm_notification, sub,
                    device_token=sub.endpoint,
                    title=icon_title,
                    body=message_plain,
                    data=push_data_payload,
                    is_apns_token=True,
                    badge=badge(),
                )
            else:
                add(
                    "APNs", send_apns_notification, sub,
                    device_token=sub.endpoint,
                    title=icon_title,
                    body=message_plain,
                    data=push_data_payload,
                    badge=badge(),
                )

    # --- UnifiedPush --------------------------------------------------------
    if up_subs:
        for sub in up_subs:
            add(
                "UnifiedPush", send_unified_push_notification, sub,
                endpoint_url=sub.endpoint,
                title=icon_title,
                body=message_plain,
                data=push_data_payload,
                badge=badge(),
            )

    return targets


def _schedule_retry(target: DispatchTarget, vehicle_id: str, vehicle_id_fk: Optional[int],
                    attempt: int, delay: float, lane: Hashable = None) -> bool:
    """Book another attempt for `target`. False when the scheduler refused it.

    The follow-up runs detached from the notification that produced it: the caller has
    long since returned its summary, so this closure has to finish the job on its own —
    including reaping a subscription that turns out to be dead on the later attempt.
    """
    def run_later() -> None:
        outcome = _send_one(target, vehicle_id, vehicle_id_fk, attempt, lane)
        if outcome.dead and vehicle_id_fk is not None:
            _reap_dead_subscriptions(vehicle_id_fk, vehicle_id, [outcome.dead])
        elif outcome.ok:
            logger.info(
                f"{target.channel}: notification for {vehicle_id} accepted on "
                f"attempt {attempt}/{MAX_SEND_ATTEMPTS}."
            )

    return _schedule(delay, run_later, _lane(lane, target.channel))


def _send_one(target: DispatchTarget, vehicle_id: str,
              vehicle_id_fk: Optional[int] = None, attempt: int = 1,
              lane: Hashable = None) -> SendOutcome:
    """Execute one target. Never raises.

    The channels signal four different things and all four are kept: a transient
    failure (rescheduled, not slept through), an exception that will fail identically
    next time (logged), a permanently dead target (reaped by the caller), and a plain
    False — "did not go out, do not retry", which every channel returns for a
    misconfiguration and which used to be discarded here.
    """
    try:
        accepted = target.sender(**target.kwargs)
    except InvalidPushTargetError as e:
        if target.subscription_id is not None:
            return SendOutcome(
                target.channel, False,
                (target.subscription_id, target.device_id or "?", str(e), target.endpoint),
            )
        logger.warning(f"{target.channel}: push target for {vehicle_id} is invalid: {e}")
        return SendOutcome(target.channel, False)
    except Exception as e:
        if target.retry and is_transient(e) and attempt < MAX_SEND_ATTEMPTS:
            delay = backoff_delay(attempt)
            if _schedule_retry(target, vehicle_id, vehicle_id_fk, attempt + 1, delay, lane):
                logger.warning(
                    f"{target.channel}: attempt {attempt}/{MAX_SEND_ATTEMPTS} for "
                    f"{vehicle_id} hit a transient error ({e}); retrying in {delay:.0f}s."
                )
                return SendOutcome(target.channel, False, retrying=True)
        logger.error(
            f"{target.channel}: notification dispatch failed for {vehicle_id} on "
            f"attempt {attempt}/{MAX_SEND_ATTEMPTS}: {e}",
            exc_info=not is_transient(e),
        )
        return SendOutcome(target.channel, False)
    return SendOutcome(target.channel, bool(accepted))


def _execute(targets: List[DispatchTarget], vehicle_id: str, vehicle_id_fk: Optional[int],
             lane: Hashable, on_done: Callable[[List[SendOutcome]], None]) -> None:
    """Send to every target in parallel; `on_done` gets the outcomes when all are in, on
    the thread of the last send. Returns without waiting. After shutdown the sends run inline."""
    outcomes: List[SendOutcome] = []
    lock = threading.Lock()

    def record(outcome: SendOutcome) -> None:
        with lock:
            outcomes.append(outcome)
            complete = len(outcomes) == len(targets)
        if complete:
            on_done(outcomes)

    for target in targets:
        def send(target: DispatchTarget = target) -> None:
            record(_send_one(target, vehicle_id, vehicle_id_fk, 1, lane))

        pool = _get_pool()
        if pool is None:
            send()
        elif not pool.submit(_lane(lane, target.channel), send):
            if _pool_shutdown:
                send()
                continue
            logger.warning(
                f"{target.channel}: notification for {vehicle_id} dropped; too many sends "
                f"of this owner are still waiting."
            )
            record(SendOutcome(target.channel, False))


def _reap_dead_subscriptions(vehicle_id_fk: int, vehicle_id: str,
                             dead: List[Tuple[int, str, str, Optional[str]]]) -> None:
    """Drop subscriptions whose target is permanently gone, in one short session."""
    db = SessionLocal()
    try:
        for subscription_id, device_id, reason, endpoint in dead:
            try:
                if not crud.push_subscription.delete_subscription(
                    db, subscription_id, vehicle_id_fk, endpoint=endpoint
                ):
                    logger.info(
                        f"Push subscription of device '{device_id}' for {vehicle_id} was "
                        f"renewed or removed meanwhile; nothing to reap."
                    )
                    continue
                logger.warning(
                    f"Removed dead push subscription (device '{device_id}') "
                    f"for {vehicle_id}: {reason}"
                )
            except Exception:
                db.rollback()
                logger.error(
                    f"Failed to remove dead push subscription {subscription_id} for {vehicle_id}",
                    exc_info=True,
                )
    finally:
        db.close()


def dispatch_notification_to_vehicle(
    vehicle_id: str,
    title: str,
    message_plain: str,
    source_protocol: str,
    message_html: Optional[str] = None,
    ntfy_priority: int = 3,
    ntfy_tags: Optional[List[str]] = None,
    fcm_data_payload: Optional[Dict[str, str]] = None,
    alert_type_char: str = 'I'
) -> bool:
    """Fan one notification out. False means the rate limiter suppressed it, so a caller
    with its own de-duplication state can release the slot; every other outcome is True.

    `source_protocol` is 'v2' or 'v3' for what a vehicle sent, 'manual' for the owner's own
    message through the API. The sends may outlast this call.
    """
    # Checked first, before any database work. Per protocol: a `both` vehicle says
    # everything twice, and the discarded copy must not use up the tokens.
    suppressed_after = rate_limiter.acquire(f"{vehicle_id}/{source_protocol}")
    if suppressed_after is not None:
        logger.info(
            f"Rate limiting: Skipping notification for vehicle {vehicle_id} "
            f"(last notification {suppressed_after:.1f}s ago, sustained interval: "
            f"{rate_limiter.interval_seconds}s, burst: {rate_limiter.burst}). "
            f"Suppressed notification: '{_one_line(title)}'"
        )
        return False

    title = _clamp(title, MAX_TITLE_CHARS) or ""
    message_plain = _clamp(message_plain, MAX_BODY_CHARS) or ""
    message_html = _clamp(message_html, MAX_HTML_BODY_CHARS)

    _plan_and_send(
        vehicle_id, title, message_plain, message_html, source_protocol, ntfy_priority,
        ntfy_tags, fcm_data_payload, alert_type_char,
        # Taken here, so a delayed dispatch still says when it happened.
        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    )
    return True


def _plan_and_send(
    vehicle_id: str, title: str, message_plain: str, message_html: Optional[str],
    source_protocol: str, ntfy_priority: int, ntfy_tags: Optional[List[str]],
    fcm_data_payload: Optional[Dict[str, str]], alert_type_char: str,
    timestamp: str, attempt: int = 1,
) -> None:
    """Resolve the targets, tell the browser, start the sends. An unreachable database
    books the whole step again; nothing has gone out before the plan is complete."""
    icon = ALERT_ICONS.get((alert_type_char or 'I').upper(), 'ℹ️')
    icon_title = f"{icon} {title}"

    db = SessionLocal()
    try:
        vehicle_db = crud.vehicle.get_vehicle_by_vehicle_id(db, vehicle_id)
        if not vehicle_db:
            logger.warning(f"Cannot dispatch notifications for unknown vehicle ID: {vehicle_id}")
            return

        if (vehicle_db.protocol == 'both' and vehicle_db.notification_preference
                and source_protocol != 'manual'):
            if source_protocol != vehicle_db.notification_preference:
                logger.info(
                    f"Skipping notification for {vehicle_id} from {source_protocol} "
                    f"due to preference '{vehicle_db.notification_preference}'."
                )
                return

        logger.info(f"Dispatching notifications for vehicle {vehicle_id}")

        # The badge count is a stored counter, so reading it is a write. Deferred behind
        # a callable and resolved at most once, by the first badge-carrying target: a
        # vehicle with no FCM/APNs/UnifiedPush recipient must not accumulate a badge for
        # notifications that were never delivered to a device that could clear it.
        # The figure sent is the owner's total over all their vehicles: the app has one
        # icon badge for every car.
        def _next_badge_count() -> int:
            from app.widget_push_service import widget_push_service
            return widget_push_service.increment_badge_count(vehicle_id) or 1

        badge_count = _memoized(_next_badge_count)

        push_data_payload = {**(fcm_data_payload or {}), "timestamp": timestamp}

        vehicle_id_fk = vehicle_db.id
        owner_id = vehicle_db.owner_id
        targets = build_dispatch_plan(
            db, vehicle_db,
            icon_title=icon_title,
            message_plain=message_plain,
            message_html=message_html,
            ntfy_priority=ntfy_priority,
            ntfy_tags=ntfy_tags,
            push_data_payload=push_data_payload,
            badge_count=badge_count,
        )
    except Exception as e:
        if not is_db_unavailable(e):
            logger.error(f"Notification dispatch for {vehicle_id} failed: {e}", exc_info=True)
            return
        log_db_unavailable(logger, "notification dispatch, to be repeated", e)

        def again() -> None:
            _plan_and_send(
                vehicle_id, title, message_plain, message_html, source_protocol,
                ntfy_priority, ntfy_tags, fcm_data_payload, alert_type_char,
                timestamp, attempt + 1,
            )

        delay = database_backoff_delay(attempt)
        if not delay or not _schedule(delay, again, f"vehicle:{vehicle_id}"):
            logger.error(
                f"Notification for {vehicle_id} lost: the database was unreachable on "
                f"{attempt} attempt(s). '{_one_line(title)}'"
            )
        return
    finally:
        # Closed before a single byte goes out: nothing below needs the session, and
        # holding one across the network I/O is what starved the connection pool.
        db.close()

    # The owner's open browser tabs, if any. Placed here on purpose: after the rate
    # limiter and the protocol preference (a protocol=both vehicle would otherwise toast
    # twice per event), after the session is closed, and *before* the no-targets return
    # — a vehicle with no push channel configured is exactly the one whose owner is
    # watching the web UI. Non-blocking: it hands a coroutine to the loop and returns.
    notify_owner_browser(
        owner_id,
        vehicle_id=vehicle_id,
        title=title,
        body=message_plain,
        alert_type_char=alert_type_char,
        source_protocol=source_protocol,
        fcm_data_payload=fcm_data_payload,
        timestamp=timestamp,
    )

    if not targets:
        logger.debug(f"No notification targets configured for {vehicle_id}.")
        return

    _execute(
        targets, vehicle_id, vehicle_id_fk, lane=owner_id,
        on_done=lambda outcomes: _finish_dispatch(vehicle_id, vehicle_id_fk, outcomes),
    )


def _finish_dispatch(vehicle_id: str, vehicle_id_fk: int, outcomes: List[SendOutcome]) -> None:
    """The summary line and the reaping, once every target has answered."""
    # Each channel logs its own detail; this is the one line that says whether the
    # notification as a whole got out. A channel that returns False has already
    # explained itself, but silently discarding that answer meant a vehicle whose every
    # recipient was misconfigured looked exactly like one that was delivered to.
    failed = [o.channel for o in outcomes if not o.ok and not o.retrying]
    retrying = [o.channel for o in outcomes if o.retrying]
    if failed or retrying:
        accepted = len(outcomes) - len(failed) - len(retrying)
        detail = []
        if failed:
            detail.append(f"failed on {', '.join(sorted(set(failed)))}")
        if retrying:
            detail.append(f"retrying {', '.join(sorted(set(retrying)))}")
        logger.warning(
            f"Notification for {vehicle_id}: {accepted}/{len(outcomes)} "
            f"target(s) accepted; {'; '.join(detail)}."
        )
    else:
        logger.info(
            f"Notification for {vehicle_id} accepted by all {len(outcomes)} target(s)."
        )

    dead = [outcome.dead for outcome in outcomes if outcome.dead]
    if dead:
        _reap_dead_subscriptions(vehicle_id_fk, vehicle_id, dead)


# The channels that carry a badge, and therefore the ones a badge reset goes to.
BADGE_PUSH_TYPES = ("fcm", "apns", "up")


def _badge_reset_subscriptions(db, owner_id: int) -> list:
    """Every badge-carrying subscription of the owner's vehicles, newest first."""
    from app.models.db import PushSubscription, Vehicle

    return (
        db.query(PushSubscription)
        .join(Vehicle, PushSubscription.vehicle_id_fk == Vehicle.id)
        .filter(Vehicle.owner_id == owner_id, PushSubscription.push_type.in_(BADGE_PUSH_TYPES))
        .order_by(PushSubscription.created_at.desc())
        .all()
    )


def build_badge_reset_plan(db, owner_id: int, exclude_device_id: Optional[str] = None) -> List[DispatchTarget]:
    """One silent badge reset per device of the account, except the one that asked.

    A device is subscribed once per vehicle, so the same token turns up several times;
    it is reset once. Capped like a notification's fan-out, newest registrations first.
    Never retried (`retry=False`): a reset that cannot go out now is dropped, exactly
    as the push service drops one it cannot deliver now. No network I/O here, as in
    build_dispatch_plan.
    """
    return _badge_reset_plan(_badge_reset_subscriptions(db, owner_id), exclude_device_id)


def _badge_reset_plan(subs: list, exclude_device_id: Optional[str]) -> List[DispatchTarget]:
    apns_via_fcm = (settings.APNS_DELIVERY_METHOD or "apns").lower() == 'fcm'
    seen = set()
    targets: List[DispatchTarget] = []
    for sub in subs:
        if exclude_device_id and sub.device_id == exclude_device_id:
            continue
        key = (sub.push_type, sub.endpoint)
        if not sub.endpoint or key in seen:
            continue
        seen.add(key)
        if len(targets) >= MAX_RECIPIENTS_PER_NOTIFICATION:
            break

        if sub.push_type == 'fcm':
            channel, sender, kwargs = "FCM", send_fcm_badge_reset, {"device_token": sub.endpoint}
        elif sub.push_type == 'apns' and apns_via_fcm:
            channel, sender, kwargs = "APNs/FCM", send_fcm_badge_reset, {
                "device_token": sub.endpoint, "is_apns_token": True}
        elif sub.push_type == 'apns':
            channel, sender, kwargs = "APNs", send_apns_badge_reset, {"device_token": sub.endpoint}
        else:
            channel, sender, kwargs = "UnifiedPush", send_unified_push_badge_reset, {
                "endpoint_url": sub.endpoint}
        targets.append(DispatchTarget(
            channel=f"{channel} badge reset",
            sender=sender,
            kwargs=kwargs,
            subscription_id=sub.id,
            device_id=sub.device_id,
            endpoint=sub.endpoint,
            retry=False,
        ))
    return targets


def _account_badge_total(db, owner_id: int) -> int:
    """The owner's unread count over all of their vehicles — what a push carries."""
    from sqlalchemy import func
    from app.models.db import Vehicle

    total = db.query(func.coalesce(func.sum(Vehicle.badge_count), 0)).filter(
        Vehicle.owner_id == owner_id
    ).scalar()
    return int(total or 0)


def dispatch_badge_reset(owner_id: int, exclude_device_id: Optional[str] = None) -> int:
    """Clear the icon badge on the account's other devices. Returns the targets tried.

    Called after a reset that actually changed a counter — one device opening the app
    means every unread push was seen, and the others would otherwise keep their badge
    (on Android: the notifications in the shade) until they are opened themselves or
    the next push sets a new count. Never raises.

    Skipped when the account has counted a push again by the time it would go out:
    the counter was cleared before the response, this runs after it, and a push
    dispatched in between would reach the other devices around the same time as the
    reset — which, arriving second, takes it out of the Android shade and sets the
    iPhone's badge to 0 over a count of 1. Skipping costs less: the new push sets the
    badge to the right figure itself, and only older notifications stay in the shade.
    """
    db = SessionLocal()
    try:
        if _account_badge_total(db, owner_id):
            logger.info(f"Badge reset for user {owner_id} skipped: a newer push was counted meanwhile.")
            return 0
        subs = _badge_reset_subscriptions(db, owner_id)
        targets = _badge_reset_plan(subs, exclude_device_id)
        # Every row a token has — one per vehicle the device follows. The reset goes
        # out once per token, so a dead one is reaped from all of them here; reaped
        # from the row it went out on alone, the others stayed until a notification
        # for each of those vehicles tried the token again.
        key_by_sub = {sub.id: (sub.push_type, sub.endpoint) for sub in subs}
        rows_by_key: Dict[Tuple[str, str], List[Tuple[int, int, Optional[str]]]] = {}
        for sub in subs:
            rows_by_key.setdefault((sub.push_type, sub.endpoint), []).append(
                (sub.id, sub.vehicle_id_fk, sub.device_id))
    except Exception as e:
        logger.error(f"Badge reset plan for user {owner_id} failed: {e}", exc_info=True)
        return 0
    finally:
        db.close()

    if not targets:
        return 0

    label = f"user {owner_id}"

    def finish(outcomes: List[SendOutcome]) -> None:
        dead_by_vehicle: Dict[int, List[Tuple[int, str, str, Optional[str]]]] = {}
        for outcome in outcomes:
            if not outcome.dead:
                continue
            sub_id, _device, reason, endpoint = outcome.dead
            for row_id, vehicle_id_fk, device_id in rows_by_key.get(key_by_sub.get(sub_id), ()):
                dead_by_vehicle.setdefault(vehicle_id_fk, []).append(
                    (row_id, device_id or "?", reason, endpoint))
        for vehicle_id_fk, dead in dead_by_vehicle.items():
            _reap_dead_subscriptions(vehicle_id_fk, label, dead)

        accepted = sum(1 for o in outcomes if o.ok)
        logger.info(f"Badge reset for {label}: {accepted}/{len(outcomes)} device(s) accepted.")

    _execute(targets, label, None, lane=owner_id, on_done=finish)
    return len(targets)
