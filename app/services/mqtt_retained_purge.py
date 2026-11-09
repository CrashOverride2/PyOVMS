"""Clears the broker's retained messages of vehicles this server no longer has.

An empty retained publish deletes one named topic (MQTT §3.3.1.3); there is no
wildcard delete. FlashMQ (and Mosquitto with `check_retain_source true`) replays a
retained message only while its publisher may still write it, so the names are
captured before the ACL revokes the module (`capture_retiring()`, called from
`regenerate_acl_file` with the prefixes the new file drops) and cleared again by a
follow-up sweep, which also clears every visible topic under a prefix without a
vehicle. Every clear re-reads the database first.
"""

import asyncio
import logging
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import paho.mqtt.client as mqtt
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session, joinedload

from app.config import settings
from app.database import SessionLocal
from app.models import db as models_db

logger = logging.getLogger(__name__)

TOPIC_ROOT = "ovms"
SUBSCRIPTION = f"{TOPIC_ROOT}/#"
# Written by the account's API keys; goes with the account.
DISCOVERY_SEGMENT = "discovery"
SKIPPED_REFUSED = "subscription refused"

# No "end of retained" marker: the replay is over once it has been quiet this long.
QUIET_SECONDS = 2.0
CAPTURE_QUIET_SECONDS = 1.0
MAX_COLLECT_SECONDS = 120.0
CAPTURE_MAX_COLLECT_SECONDS = 10.0
CONNECT_TIMEOUT_SECONDS = 15.0
CAPTURE_CONNECT_TIMEOUT_SECONDS = 5.0
PUBLISH_TIMEOUT_SECONDS = 30.0
CAPTURE_PUBLISH_TIMEOUT_SECONDS = 5.0

FIRST_SWEEP_DELAY_SECONDS = 600
SWEEP_INTERVAL_SECONDS = 6 * 3600
RETRY_AFTER_FAILURE_SECONDS = 300
# FlashMQ re-reads the ACL within about a second of the write; Mosquitto needs SIGHUP.
AFTER_REVOCATION_DELAY_SECONDS = 30.0
POLL_SECONDS = 1.0
# How many purged prefixes one log line names; the count is always complete.
LOGGED_PREFIXES = 20


@dataclass
class SweepResult:
    prefixes_seen: int = 0
    purged: Dict[str, List[str]] = field(default_factory=dict)
    topics_cleared: int = 0
    skipped: Optional[str] = None


def _known_owners(db: Session) -> Tuple[Set[Tuple[str, str]], Set[str], int]:
    """(owner username, VID) of every V3/both vehicle, every username, and the vehicle count."""
    vehicles = db.query(models_db.Vehicle).options(joinedload(models_db.Vehicle.owner)).all()
    known = {
        (v.owner.username, v.vehicle_id.upper())
        for v in vehicles
        if v.owner is not None and v.owner.username and v.protocol in ("v3", "both")
    }
    usernames = {name for (name,) in db.query(models_db.User.username).all() if name}
    return known, usernames, len(vehicles)


def _prefix_of(topic: str) -> Optional[Tuple[str, str]]:
    parts = topic.split("/")
    if len(parts) < 3 or parts[0] != TOPIC_ROOT or not parts[1] or not parts[2]:
        return None
    return parts[1], parts[2]


def _is_stale(username: str, segment: str, known: Set[Tuple[str, str]], usernames: Set[str]) -> bool:
    """Username compared exactly, vehicle id case-insensitively."""
    if (username, segment.upper()) in known:
        return False
    if segment == DISCOVERY_SEGMENT and username in usernames:
        return False
    return True


def orphaned_prefixes(
    retained_topics: Iterable[str],
    known_vehicles: Set[Tuple[str, str]],
    usernames: Set[str],
) -> Dict[str, List[str]]:
    """Retained topics no vehicle of ours publishes, grouped by `ovms/<user>/<segment>`."""
    orphans: Dict[str, List[str]] = {}
    for topic in retained_topics:
        prefix = _prefix_of(topic)
        if prefix is None or not _is_stale(*prefix, known_vehicles, usernames):
            continue
        orphans.setdefault(f"{TOPIC_ROOT}/{prefix[0]}/{prefix[1]}", []).append(topic)
    for topics in orphans.values():
        topics.sort()
    return orphans


def acl_write_prefixes(acl_lines: Iterable[str]) -> Set[str]:
    """The `ovms/<user>/<segment>` prefixes an ACL file grants write on."""
    prefixes: Set[str] = set()
    for line in acl_lines:
        parts = line.split()
        if len(parts) != 3 or parts[0] != "topic" or parts[1] not in ("write", "readwrite"):
            continue
        levels = parts[2].split("/")
        if len(levels) < 4 or levels[0] != TOPIC_ROOT:
            continue
        if _valid_segment(levels[1]) and _valid_segment(levels[2]):
            prefixes.add(f"{TOPIC_ROOT}/{levels[1]}/{levels[2]}")
    return prefixes


class _BrokerSession:
    """One connection of the purge account: gather retained replays, clear topics."""

    def __init__(self, connect_timeout: float = CONNECT_TIMEOUT_SECONDS):
        self._connect_timeout = connect_timeout
        self._connected = threading.Event()
        self._connect_failed: Optional[str] = None
        self._acked: Dict[int, threading.Event] = {}
        self._reason_codes: Dict[int, list] = {}
        self._lock = threading.Lock()
        self._filters: Tuple[str, ...] = ()
        self._topics: Set[str] = set()
        self._last_retained = 0.0
        self._client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
            client_id=f"pyovms_purge_{secrets.token_hex(6)}",
            clean_session=True,
            protocol=mqtt.MQTTv311,
        )
        self._client.username_pw_set(
            settings.MQTT_BACKEND_RETAIN_PURGE_USER, settings.MQTT_BACKEND_RETAIN_PURGE_PASS
        )
        self._client.on_connect = self._on_connect
        self._client.on_subscribe = self._on_ack
        self._client.on_unsubscribe = self._on_ack
        self._client.on_message = self._on_message

    def _on_connect(self, client, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            self._connect_failed = str(reason_code)
        self._connected.set()

    def _on_ack(self, client, userdata, mid, reason_codes, properties):
        with self._lock:
            self._reason_codes[mid] = list(reason_codes)
            self._last_retained = time.monotonic()
            event = self._acked.setdefault(mid, threading.Event())
        event.set()

    def _on_message(self, client, userdata, msg):
        # Only the replay carries the flag; an empty one is a deletion.
        if not msg.retain or not msg.payload:
            return
        with self._lock:
            if not any(mqtt.topic_matches_sub(f, msg.topic) for f in self._filters):
                return
            self._topics.add(msg.topic)
            self._last_retained = time.monotonic()

    def _wait_ack(self, mid: int) -> bool:
        with self._lock:
            event = self._acked.setdefault(mid, threading.Event())
        return event.wait(self._connect_timeout)

    def __enter__(self) -> "_BrokerSession":
        self._client.connect(settings.MQTT_BROKER_HOST, settings.MQTT_BROKER_PORT, keepalive=60)
        self._client.loop_start()
        if not self._connected.wait(self._connect_timeout):
            self.__exit__(None, None, None)
            raise ConnectionError("no CONNACK from the broker")
        if self._connect_failed:
            self.__exit__(None, None, None)
            raise ConnectionError(f"broker refused the login: {self._connect_failed}")
        return self

    def __exit__(self, *exc) -> None:
        try:
            self._client.disconnect()
        finally:
            self._client.loop_stop()

    def collect(
        self,
        topic_filters: Sequence[str],
        quiet_seconds: float = QUIET_SECONDS,
        max_seconds: float = MAX_COLLECT_SECONDS,
        stop: Optional[threading.Event] = None,
    ) -> Dict[str, Optional[Set[str]]]:
        """The retained topics under each filter, None for one the broker refused.
        All filters go in one SUBSCRIBE. Raises TimeoutError without a SUBACK."""
        filters = tuple(dict.fromkeys(topic_filters))
        if not filters:
            return {}
        with self._lock:
            self._filters = filters
            self._topics = set()
        _, mid = self._client.subscribe([(f, 0) for f in filters])
        if not self._wait_ack(mid):
            raise TimeoutError(f"no SUBACK within {self._connect_timeout}s")
        with self._lock:
            codes = self._reason_codes.get(mid, [])
        refused = {f for i, f in enumerate(filters) if i >= len(codes) or codes[i].is_failure}
        started = time.monotonic()
        while not (stop is not None and stop.is_set()):
            now = time.monotonic()
            with self._lock:
                quiet_for = now - self._last_retained
            if quiet_for >= quiet_seconds:
                break
            if now - started >= max_seconds:
                logger.warning(
                    "Retained purge: the broker was still replaying %s after %ss; "
                    "continuing with what arrived.", ", ".join(filters), max_seconds)
                break
            time.sleep(0.05)
        # Unsubscribe before clearing, or the empty publishes come back to us.
        accepted = [f for f in filters if f not in refused]
        if accepted:
            _, mid = self._client.unsubscribe(accepted)
            self._wait_ack(mid)
        with self._lock:
            self._filters = ()
            topics = set(self._topics)
        return {
            f: None if f in refused else {t for t in topics if mqtt.topic_matches_sub(f, t)}
            for f in filters
        }

    def clear(self, topics: Iterable[str], timeout: float = PUBLISH_TIMEOUT_SECONDS) -> Set[str]:
        """Deletes each topic; returns those acknowledged within `timeout`."""
        infos = [(topic, self._client.publish(topic, b"", qos=1, retain=True)) for topic in topics]
        deadline = time.monotonic() + timeout
        cleared: Set[str] = set()
        for topic, info in infos:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                try:
                    info.wait_for_publish(remaining)
                except (RuntimeError, ValueError):
                    continue
            if info.is_published():
                cleared.add(topic)
        return cleared


def _valid_segment(segment: str) -> bool:
    return bool(segment) and not any(ch in segment for ch in "+#/")


class RetainedPurge:
    def __init__(self, session_factory: Callable[[], Session] = SessionLocal):
        self._session_factory = session_factory
        self._lock = threading.Lock()
        self._sweep_lock = threading.Lock()
        self._capture_lock = threading.Lock()
        self._due_at: Optional[float] = None
        self._retiring: Set[str] = set()
        # Prefix -> names captured before the revocation, cleared again by the sweep.
        self._captured: Dict[str, Set[str]] = {}
        self._stop = threading.Event()

    @staticmethod
    def is_enabled() -> bool:
        return bool(
            settings.MQTT_BROKER_HOST
            and settings.MQTT_BROKER_HOST.strip()
            and settings.MQTT_BACKEND_RETAIN_PURGE_USER
            and settings.MQTT_BACKEND_RETAIN_PURGE_PASS
        )

    def retire(self, username: Optional[str], segments: Iterable[str]) -> None:
        """Names prefixes about to go stale (call after the commit) and schedules the
        follow-up sweep. The ACL diff covers prefixes with a write grant; this covers
        those without one."""
        if not self.is_enabled() or not username or not _valid_segment(username):
            return
        prefixes = {f"{TOPIC_ROOT}/{username}/{s}" for s in segments if _valid_segment(s)}
        if not prefixes:
            return
        with self._lock:
            self._retiring |= prefixes
            self._due_at = time.monotonic() + AFTER_REVOCATION_DELAY_SECONDS

    def _still_stale(self, prefixes: Iterable[str]) -> Set[str]:
        db = self._session_factory()
        try:
            known, usernames, vehicle_count = _known_owners(db)
        finally:
            db.close()
        if vehicle_count == 0:
            # More likely the wrong database than every vehicle deleted.
            return set()
        return {p for p in prefixes if _is_stale(*p.split("/")[1:3], known, usernames)}

    def capture_retiring(self, dropped: Iterable[str] = ()) -> None:
        """Clears and remembers what the dropped and retired prefixes still show.
        Called by `regenerate_acl_file` before writing. Blocking, never raises."""
        if not self.is_enabled():
            return
        extra = {p for p in dropped
                 if p.count("/") == 2 and p.startswith(f"{TOPIC_ROOT}/")
                 and all(map(_valid_segment, p.split("/")[1:]))}
        with self._capture_lock:
            with self._lock:
                pending, self._retiring = self._retiring | extra, set()
            if pending:
                self._capture(pending)

    def _capture(self, pending: Set[str]) -> None:
        try:
            candidates = sorted(self._still_stale(pending))
            if not candidates:
                return
            captured: Dict[str, Set[str]] = {}
            with _BrokerSession(CAPTURE_CONNECT_TIMEOUT_SECONDS) as broker:
                # No stop event: the shutdown flush still revokes behind this.
                replayed = broker.collect(
                    [f"{p}/#" for p in candidates], CAPTURE_QUIET_SECONDS, CAPTURE_MAX_COLLECT_SECONDS)
                refused = [p for p in candidates if replayed.get(f"{p}/#") is None]
                if refused:
                    logger.error(
                        "Retained purge: the broker refused %s to %s. The account needs "
                        "'topic readwrite %s' in the ACL.",
                        ", ".join(f"'{p}/#'" for p in refused),
                        settings.MQTT_BACKEND_RETAIN_PURGE_USER, SUBSCRIPTION)
                # Re-read after the collection: a prefix registered again is live.
                stale = self._still_stale(p for p in candidates if p not in refused)
                for prefix in sorted(stale):
                    captured[prefix] = replayed[f"{prefix}/#"]
                topics = sorted(t for names in captured.values() for t in names)
                if topics:
                    broker.clear(topics, CAPTURE_PUBLISH_TIMEOUT_SECONDS)
            with self._lock:
                for prefix, names in captured.items():
                    self._captured.setdefault(prefix, set()).update(names)
                if any(captured.values()):
                    self._due_at = time.monotonic() + AFTER_REVOCATION_DELAY_SECONDS
            if captured:
                counts = ", ".join(f"{p}: {len(t)}" for p, t in sorted(captured.items()))
                logger.info("Retained purge: captured and cleared before the revocation — %s", counts)
        except Exception as e:
            logger.warning(
                "Retained purge: capture before the revocation failed (%s). On a broker "
                "that checks the publisher (FlashMQ), %s stays stored and hidden.",
                e, ", ".join(sorted(pending)))

    def _requested_due(self, now: float) -> bool:
        with self._lock:
            return self._due_at is not None and self._due_at <= now

    def sweep(self) -> SweepResult:
        """One complete pass. Blocking; run it off the event loop."""
        with self._sweep_lock:
            self.capture_retiring()
            with self._lock:
                captured, self._captured = self._captured, {}
            result = SweepResult()
            cleared: Set[str] = set()
            try:
                with _BrokerSession() as broker:
                    topics = broker.collect([SUBSCRIPTION], stop=self._stop)[SUBSCRIPTION]
                    if topics is None:
                        result.skipped = SKIPPED_REFUSED
                        logger.error(
                            "Retained purge: the broker refused '%s' to %s. The account needs "
                            "'topic readwrite %s' in the ACL.",
                            SUBSCRIPTION, settings.MQTT_BACKEND_RETAIN_PURGE_USER, SUBSCRIPTION)
                        return result
                    if self._stop.is_set():
                        result.skipped = "shutdown"
                        return result
                    # Read after the collection.
                    db = self._session_factory()
                    try:
                        known, usernames, vehicle_count = _known_owners(db)
                    finally:
                        db.close()
                    captured = {p: names for p, names in captured.items()
                                if _is_stale(*p.split("/")[1:3], known, usernames)}
                    result.prefixes_seen = len({"/".join(t.split("/")[:3]) for t in topics})
                    orphans = orphaned_prefixes(topics, known, usernames)
                    if orphans and vehicle_count == 0:
                        # More likely the wrong database; captured names are kept.
                        result.skipped = "no vehicles in the database"
                        logger.warning(
                            "Retained purge skipped: the database has no vehicles, but the "
                            "broker holds retained data under %d prefixes. Nothing deleted.",
                            result.prefixes_seen)
                        return result
                    for prefix, names in captured.items():
                        merged = set(orphans.get(prefix, ())) | names
                        if merged:
                            orphans[prefix] = sorted(merged)
                    result.purged = orphans
                    if orphans:
                        cleared = broker.clear(
                            t for prefix_topics in orphans.values() for t in prefix_topics)
                        result.topics_cleared = len(cleared)
            finally:
                # Names not acknowledged as cleared wait for the next pass.
                self._restore_captured({p: names - cleared for p, names in captured.items()})
            self._log_result(result)
            return result

    def _restore_captured(self, captured: Dict[str, Set[str]]) -> None:
        with self._lock:
            for prefix, names in captured.items():
                if names:
                    self._captured.setdefault(prefix, set()).update(names)

    @staticmethod
    def _log_result(result: SweepResult) -> None:
        total = sum(len(t) for t in result.purged.values())
        if not result.purged:
            logger.info("Retained purge: %d prefixes with retained data, none stale.",
                        result.prefixes_seen)
            return
        names = sorted(result.purged)
        listed = ", ".join(names[:LOGGED_PREFIXES])
        more = f" and {len(names) - LOGGED_PREFIXES} more" if len(names) > LOGGED_PREFIXES else ""
        logger.info(
            "Retained purge: cleared %d of %d retained topics under %d prefixes "
            "without a vehicle: %s%s", result.topics_cleared, total, len(names), listed, more)
        if result.topics_cleared < total:
            logger.warning(
                "Retained purge: %d topics were not acknowledged; the next sweep "
                "retries them.", total - result.topics_cleared)

    async def run(self, shutdown_event: asyncio.Event,
                  revocations_pending: Callable[[], bool] = lambda: False) -> None:
        """No sweep while `revocations_pending()`: the module could publish its data back."""
        if not self.is_enabled():
            logger.info("Retained purge not started (MQTT broker or purge account not configured).")
            return
        self._stop.clear()
        next_periodic = time.monotonic() + FIRST_SWEEP_DELAY_SECONDS
        try:
            while not shutdown_event.is_set():
                await asyncio.sleep(POLL_SECONDS)
                now = time.monotonic()
                if now < next_periodic and not self._requested_due(now):
                    continue
                if revocations_pending():
                    continue
                with self._lock:
                    self._due_at = None
                interval = SWEEP_INTERVAL_SECONDS
                try:
                    result = await run_in_threadpool(self.sweep)
                    if result.skipped == SKIPPED_REFUSED:
                        interval = RETRY_AFTER_FAILURE_SECONDS
                except Exception as e:
                    logger.error(f"Retained purge failed: {e}", exc_info=True)
                    interval = RETRY_AFTER_FAILURE_SECONDS
                next_periodic = time.monotonic() + interval
        except asyncio.CancelledError:
            pass
        finally:
            self._stop.set()
            logger.info("Retained purge stopped.")


retained_purge = RetainedPurge()
