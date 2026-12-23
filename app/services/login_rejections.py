"""Tells an owner by mail that their vehicle keeps being refused at the login.

V2 refuses the login itself and reports it here (`record()`); MQTT logins are refused by
the broker, whose log is followed when MQTT_BROKER_LOG_FILE names it (FlashMQ).

Only what lasts is mailed (MIN_REJECTIONS over MIN_DURATION, the vehicle not heard
meanwhile), once per outage. Anyone can fail a login under anyone's vehicle id, so the
mail quotes nothing written freely, and MAX_MAILS_PER_DAY holds per owner and address.
"""
import asyncio
import datetime
import ipaddress
import logging
import os
import re
import threading
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

from fastapi.concurrency import run_in_threadpool

from app.config import settings
from app.database import SessionLocal
from app.models import db as models_db
from app.security_events import SecurityEventType, security_event_logger
from app.security_manager import _SlidingWindow
from app.utils.db_errors import is_db_unavailable, log_db_unavailable
from app.utils.timestamps import as_utc

logger = logging.getLogger(__name__)

MIN_REJECTIONS = 5
MIN_DURATION = datetime.timedelta(minutes=30)
# A login refused after a day of silence starts a new count.
MAX_PAUSE = datetime.timedelta(hours=24)

# After a mail: the next one only after a login that worked and a week, or after a
# month for a vehicle that never got in.
REPEAT_AFTER_SUCCESS = datetime.timedelta(days=7)
REPEAT_ANYWAY = datetime.timedelta(days=30)

MAX_MAILS_PER_DAY = 5

POLL_SECONDS = 10
CHECK_EVERY_POLLS = 6

# More than this since the last poll is skipped: it is a flood, and the newest part says enough.
MAX_BYTES_PER_POLL = 4 * 1024 * 1024

# "… Removing client '[ClientID='car1', username='CAR1', fd=9, …, address='192.0.2.1', …]'.
# Reason(s): Access denied". No quote inside a name: a client id is anyone's text.
_FLASHMQ_REFUSED = re.compile(
    r"Removing client '\[ClientID='(?P<client_id>[^']*)', username='(?P<username>[^']*)', fd=\d+, "
    r"[^']*transport='[^']*', address='(?P<address>[^']*)'[^']*'\. Reason\(s\): Access denied\s*$"
)


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _address(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _existing_vehicles(names: Iterable[str]) -> Set[str]:
    wanted = [n for n in set(names) if 0 < len(n) <= 32 and n.isprintable()]  # as wide as the column
    known: Set[str] = set()
    db = SessionLocal()
    try:
        for i in range(0, len(wanted), 500):
            rows = db.query(models_db.Vehicle.vehicle_id).filter(models_db.Vehicle.vehicle_id.in_(wanted[i:i + 500]))
            known.update(vehicle_id for (vehicle_id,) in rows)
    except Exception as e:
        if not is_db_unavailable(e):
            raise
        log_db_unavailable(logger, "refused vehicle logins", e)
    finally:
        db.close()
    return known


@dataclass
class _Refusals:
    first: datetime.datetime
    last: datetime.datetime
    count: int = 1
    address: Optional[str] = None
    wrong_username: bool = False


class LogFollower:
    """The lines added to a log file since the last call, across rotation by either method."""

    def __init__(self, path: str):
        self.path = path
        self._inode: Optional[int] = None
        self._offset = 0
        self._failed = False

    def new_lines(self) -> List[str]:
        try:
            with open(self.path, "rb") as f:
                stat = os.fstat(f.fileno())
                if self._inode is None:
                    # The first look: what was refused before this server ran is not counted.
                    self._inode, self._offset = stat.st_ino, stat.st_size
                    return []
                if stat.st_ino != self._inode or stat.st_size < self._offset:
                    self._inode, self._offset = stat.st_ino, 0
                self._offset = max(self._offset, stat.st_size - MAX_BYTES_PER_POLL)
                f.seek(self._offset)
                data = f.read(MAX_BYTES_PER_POLL)
        except OSError as e:
            if not self._failed:
                logger.warning(f"Broker log {self.path} cannot be read; refused MQTT logins go unnoticed: {e}")
            self._failed = True
            return []
        self._failed = False
        end = data.rfind(b"\n") + 1  # a line still being written waits for the next call
        self._offset += end
        return data[:end].decode("utf-8", "replace").split("\n")


class LoginRejectionWatch:
    def __init__(self):
        # (protocol, vehicle id). Existing vehicles only, so strangers cannot fill it.
        self._refused: Dict[Tuple[str, str], _Refusals] = {}
        self._lock = threading.Lock()
        self._mails = _SlidingWindow(limit=MAX_MAILS_PER_DAY, window=24 * 3600)

    def record(self, protocol: str, vehicle_id: str, address: str = "", wrong_username: bool = False) -> None:
        """One refused login of an existing vehicle. In memory only: called from the event loop."""
        key = (protocol, vehicle_id.upper())
        now = _now()
        with self._lock:
            entry = self._refused.get(key)
            if entry is None or now - entry.last > MAX_PAUSE:
                entry = self._refused[key] = _Refusals(first=now, last=now)
            else:
                entry.last = now
                entry.count += 1
            entry.address = _address(address)
            entry.wrong_username = wrong_username

    def read_broker_log(self, lines: List[str]) -> None:
        refused = [match for line in lines
                   if "Access denied" in line and (match := _FLASHMQ_REFUSED.search(line))]
        if not refused:
            return
        known = _existing_vehicles(match[name].upper() for match in refused for name in ("username", "client_id"))
        for match in refused:
            # With a mistyped user name, the client id says whose module it is.
            for name in (match["username"], match["client_id"]):
                if name.upper() in known:
                    self.record("mqtt", name, match["address"],
                                wrong_username=match["username"] != name.upper())
                    break

    def forget(self, vehicle_id: str) -> None:
        """The vehicle was deleted or renamed, or its password changed: the count starts again."""
        with self._lock:
            for protocol in ("mqtt", "v2"):
                self._refused.pop((protocol, vehicle_id.upper()), None)

    def check(self) -> int:
        """Mail the owners whose vehicle has been refused for long enough. Returns the mails."""
        now = _now()
        with self._lock:
            for key in [k for k, r in self._refused.items() if now - r.last > MAX_PAUSE]:
                del self._refused[key]
            due = [(k, r) for k, r in self._refused.items()
                   if r.count >= MIN_REJECTIONS and r.last - r.first >= MIN_DURATION]
        if not due:
            return 0
        sent = 0
        db = SessionLocal()
        try:
            for key, refusals in due:
                try:
                    sent += self._handle(db, key, refusals)
                except Exception as e:
                    db.rollback()
                    if is_db_unavailable(e):
                        log_db_unavailable(logger, "refused vehicle logins", e)
                        break  # kept, for the next check
                    logger.error(f"Refused logins of {key[1]} could not be reported: {e}", exc_info=True)
                # Told, or nobody to tell. Whoever goes on is counted afresh.
                with self._lock:
                    self._refused.pop(key, None)
        finally:
            db.close()
        return sent

    def _handle(self, db, key: Tuple[str, str], refusals: _Refusals) -> bool:
        from app import crud, notifications

        protocol, vehicle_id = key
        vehicle: Optional[models_db.Vehicle] = crud.vehicle.get_vehicle_by_vehicle_id(db, vehicle_id)
        if vehicle is None or not vehicle.owner or not vehicle.owner.is_active:
            return False

        # On either protocol: a vehicle that is heard at all is not the one refused.
        last_seen = max(filter(None, map(as_utc, (vehicle.last_seen_v3, vehicle.last_seen_tcp))), default=None)
        if last_seen is not None and last_seen >= refusals.first:
            return False
        previous_mail = vehicle.login_rejected_mail_at
        mailed_at = as_utc(previous_mail)
        if mailed_at is not None:
            got_in_since = last_seen is not None and last_seen > mailed_at
            if _now() - mailed_at < (REPEAT_AFTER_SUCCESS if got_in_since else REPEAT_ANYWAY):
                return False

        if protocol == "mqtt" and vehicle.protocol == "v2":
            reason = "v2_only"
        else:
            reason = "username" if refusals.wrong_username else "password"
        owner_id, email, username, timezone = (
            vehicle.owner.id, vehicle.owner.email, vehicle.owner.username, vehicle.owner.timezone)

        # Committed before the mail goes out, or a failing write would mail again every check.
        vehicle.login_rejected_mail_at = _now()
        db.commit()
        if not (
            self._mails.allow(owner_id) and self._mails.allow(email.lower())
            and notifications.send_vehicle_login_rejected_email(
                vehicle_id=vehicle_id, owner_email=email, username=username,
                protocol=protocol, reason=reason, count=refusals.count, address=refusals.address,
                since=refusals.first, last_seen=last_seen, timezone=timezone,
            )
        ):
            vehicle.login_rejected_mail_at = previous_mail
            db.commit()
            return False
        logger.info(f"Told the owner of {vehicle_id}: {refusals.count} refused {protocol} logins.")
        security_event_logger.log_event(
            db=db, event_type=SecurityEventType.VEHICLE_LOGIN_REJECTED, user_id=owner_id,
            username=username, ip_address=refusals.address,
            details={"vehicle_id": vehicle_id, "protocol": protocol, "reason": reason,
                     "count": refusals.count},
        )
        return True

    async def run(self, shutdown_event: asyncio.Event) -> None:
        follower = LogFollower(settings.MQTT_BROKER_LOG_FILE) if settings.MQTT_BROKER_LOG_FILE else None

        def poll(check: bool) -> None:
            if follower:
                self.read_broker_log(follower.new_lines())
            if check:
                self.check()

        polls = 0
        while not shutdown_event.is_set():
            polls += 1
            try:
                await run_in_threadpool(poll, polls % CHECK_EVERY_POLLS == 0)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Watching for refused vehicle logins failed: {e}", exc_info=True)
            try:
                await asyncio.wait_for(shutdown_event.wait(), timeout=POLL_SECONDS)
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                break
        logger.info("Refused login watch finished.")


login_rejection_watch = LoginRejectionWatch()
