"""Decides which metric values become rows, and writes them in batches.

Per vehicle and metric: changes beyond the deadband are kept, at most one row per
interval (held changes are written later with their own time), a heartbeat repeats an
unchanged value, and silence closes the line at the last contact (`ends_line`).
Retained values are neither samples nor seeds (their age is unknown); a restart
resumes from the last stored row. For a `both` vehicle V2 counts only while V3 is silent.

`process()` only updates memory; a writer thread flushes in one transaction.
"""
import datetime
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Optional
from zoneinfo import ZoneInfo

from sqlalchemy import and_, func, or_
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.database import engine
from app.models import db as models_db
from app.utils.db_errors import is_db_unavailable, log_db_unavailable
from app.utils.timestamps import as_utc
from . import models
from .definitions import ACTIVITY_METRICS, METRICS, ZERO_NEEDS_HISTORY, parse_flag, parse_value

logger = logging.getLogger(__name__)

# Beyond this the oldest pending rows are dropped.
MAX_PENDING_ROWS = 50_000

# How often the writer re-reads a vehicle's opt-in (crud applies changes at once).
ENABLED_RECHECK_SECONDS = 60

# Closer than this to the last row, that row ends the line instead of a closing row.
CLOSE_MIN_SECONDS = 60


@dataclass
class _MetricState:
    value: Optional[float] = None
    written_at: Optional[datetime.datetime] = None
    written_value: Optional[float] = None
    held: Optional[tuple[float, datetime.datetime]] = None


@dataclass
class _VehicleState:
    metrics: dict = field(default_factory=dict)
    last_heard: Optional[datetime.datetime] = None
    last_v3_heard: Optional[float] = None  # monotonic
    activity: dict = field(default_factory=dict)
    closed: bool = True
    db_id: Optional[int] = None
    # The opt-in as last read; None = not read yet (values are held meanwhile).
    enabled: Optional[bool] = None
    checked_at: Optional[float] = None  # monotonic
    # ZERO_NEEDS_HISTORY metrics seen non-zero; `seeded`: stored rows were read.
    nonzero: set = field(default_factory=set)
    seeded: bool = False

    def active(self) -> bool:
        return any(self.activity.values())


@dataclass(frozen=True)
class _Row:
    vehicle_id: str
    metric: str
    timestamp: datetime.datetime
    value: float
    ends_line: bool = False


_UTC = datetime.timezone.utc


def owner_zone(name: Optional[str]) -> datetime.tzinfo:
    """The zone of a profile's `timezone`; UTC for one this system does not know."""
    if not name:
        return _UTC
    try:
        return ZoneInfo(name)
    except (ValueError, KeyError, OSError):
        return _UTC


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


class MetricRecorder:
    def __init__(self, session_factory=None):
        self._lock = threading.Lock()
        # stop() may flush while a timed-out writer still does.
        self._flush_lock = threading.Lock()
        self._vehicles: dict[str, _VehicleState] = {}
        self._rows: list[_Row] = []
        # Stored rows to mark `ends_line`: (vehicle, metric, time).
        self._ends: list[tuple] = []
        self._dropped = 0
        self._written = 0
        self._session_factory = session_factory or sessionmaker(autocommit=False, autoflush=False, bind=engine)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        # V3 counts as heard at start, so V2 does not fill the first minutes.
        self._born = time.monotonic()

    # ----------------------------------------------------------------- input

    def process(self, vehicle_id: str, metric: str, raw_value, timestamp: datetime.datetime, *,
                source: str = "v3", retained: bool = False, protocol: Optional[str] = None) -> None:
        """One metric message. Cheap and in memory only; never raises."""
        if not settings.METRIC_HISTORY_ENABLED:
            return
        try:
            definition = METRICS.get(metric)
            if definition is None and metric not in ACTIVITY_METRICS and retained:
                return
            with self._lock:
                state = self._vehicles.get(vehicle_id)
                if state is None:
                    state = self._vehicles[vehicle_id] = _VehicleState()
                if state.enabled is False:
                    return
                if not self._accepts_source(state, source, protocol, retained):
                    return
                if not retained:
                    self._heard(state, timestamp)
                if metric in ACTIVITY_METRICS:
                    flag = parse_flag(raw_value)
                    if flag is not None:
                        state.activity[metric] = flag
                    return
                if definition is None:
                    return
                value = parse_value(raw_value)
                if value is None:
                    return
                if metric in ZERO_NEEDS_HISTORY:
                    if value != 0:
                        state.nonzero.add(metric)
                    elif metric not in state.nonzero:
                        return
                self._take(vehicle_id, state, metric, definition.deadband, value, timestamp, retained)
        except Exception as e:
            logger.error(f"Metric history: could not take {metric} of {vehicle_id}: {e}", exc_info=True)

    def process_values(self, vehicle_id: str, values: dict, timestamp: datetime.datetime, *,
                       source: str, protocol: Optional[str]) -> None:
        """Several values of one message (a V2 frame). None means "not in this frame"."""
        for metric, value in values.items():
            if value is not None:
                self.process(vehicle_id, metric, value, timestamp, source=source, protocol=protocol)

    def _accepts_source(self, state: _VehicleState, source: str, protocol: Optional[str],
                        retained: bool) -> bool:
        if source == "v3":
            if not retained:
                state.last_v3_heard = time.monotonic()
            return True
        # V2
        if protocol == "v3":
            return False
        if protocol == "both":
            since = state.last_v3_heard if state.last_v3_heard is not None else self._born
            return time.monotonic() - since >= settings.METRIC_HISTORY_V2_FALLBACK_SECONDS
        return True

    @staticmethod
    def _heard(state: _VehicleState, timestamp: datetime.datetime) -> None:
        if state.last_heard is None or timestamp > state.last_heard:
            state.last_heard = timestamp
        state.closed = False

    def _take(self, vehicle_id: str, state: _VehicleState, metric: str, deadband: float,
              value: float, timestamp: datetime.datetime, retained: bool) -> None:
        if retained:
            # Neither a sample nor a seed; `refresh()` seeds from stored rows.
            return
        ms = state.metrics.get(metric)
        if ms is None:
            ms = state.metrics[metric] = _MetricState()
        ms.value = value
        if ms.written_at is None:
            self._write(vehicle_id, metric, ms, value, timestamp)
            return
        if abs(value - ms.written_value) < deadband:
            ms.held = None
            return
        interval = self._interval(state)
        if (timestamp - ms.written_at).total_seconds() >= interval:
            self._write(vehicle_id, metric, ms, value, timestamp)
        else:
            ms.held = (value, timestamp)

    @staticmethod
    def _interval(state: _VehicleState) -> float:
        if state.active():
            return settings.METRIC_HISTORY_ACTIVE_INTERVAL_SECONDS
        return settings.METRIC_HISTORY_MIN_INTERVAL_SECONDS

    def _write(self, vehicle_id: str, metric: str, ms: _MetricState, value: float,
               timestamp: datetime.datetime, *, ends_line: bool = False) -> None:
        if ms.written_at is not None and timestamp < ms.written_at:
            # A clock correction must not put a row before the one it follows.
            timestamp = ms.written_at
        self._rows.append(_Row(vehicle_id, metric, timestamp, value, ends_line))
        ms.written_at = timestamp
        ms.written_value = value
        ms.held = None
        if len(self._rows) > MAX_PENDING_ROWS:
            overflow = len(self._rows) - MAX_PENDING_ROWS
            del self._rows[:overflow]
            self._dropped += overflow

    # ------------------------------------------------------------ the clock

    def tick(self, now: Optional[datetime.datetime] = None, *, final: bool = False) -> None:
        """Held values, heartbeats, the closing row. Called by the writer before a flush.

        `final` (shutdown) writes every held value and closes every line.
        """
        now = now or _utc_now()
        silence = settings.METRIC_HISTORY_SILENCE_SECONDS
        heartbeat = settings.METRIC_HISTORY_HEARTBEAT_SECONDS
        with self._lock:
            for vehicle_id, state in self._vehicles.items():
                interval = self._interval(state)
                for metric, ms in state.metrics.items():
                    if ms.held is not None and (final or (now - ms.written_at).total_seconds() >= interval):
                        held_value, held_at = ms.held
                        self._write(vehicle_id, metric, ms, held_value, held_at)
                if state.last_heard is None or state.closed:
                    continue
                heard = state.last_heard
                if not final and (now - heard).total_seconds() < silence:
                    for metric, ms in state.metrics.items():
                        if ms.value is None or ms.held is not None:
                            continue
                        if ms.written_at is None or (heard - ms.written_at).total_seconds() >= heartbeat:
                            self._write(vehicle_id, metric, ms, ms.value, heard)
                else:
                    for metric, ms in state.metrics.items():
                        if ms.value is None:
                            continue
                        if ms.written_at is not None and (heard - ms.written_at).total_seconds() < CLOSE_MIN_SECONDS:
                            # Same burst: mark that row instead of repeating it.
                            self._mark_end(vehicle_id, metric, ms.written_at)
                            continue
                        self._write(vehicle_id, metric, ms, ms.value, heard, ends_line=True)
                    state.closed = True

    def _mark_end(self, vehicle_id: str, metric: str, timestamp: datetime.datetime) -> None:
        """Under the lock: the row of `metric` at `timestamp` ends the line."""
        for i in range(len(self._rows) - 1, -1, -1):
            r = self._rows[i]
            if r.vehicle_id == vehicle_id and r.metric == metric and r.timestamp == timestamp:
                self._rows[i] = _Row(vehicle_id, metric, timestamp, r.value, True)
                return
        self._ends.append((vehicle_id, metric, timestamp))

    def set_enabled(self, vehicle_id: Optional[str], enabled: bool) -> None:
        """The owner switched the recording on or off (crud, after the commit)."""
        if not vehicle_id:
            return
        with self._lock:
            state = self._vehicles.get(vehicle_id.upper())
            if state is not None:
                self._apply_enabled(vehicle_id.upper(), state, enabled, time.monotonic())

    def _apply_enabled(self, vehicle_id: str, state: _VehicleState, enabled: bool,
                       now: float) -> None:
        """Under the lock. Off: what is held goes, and nothing is taken any more."""
        state.checked_at = now
        if enabled:
            state.enabled = True
            return
        if state.enabled is not False:
            state.metrics.clear()
            state.closed = True
            self._rows = [r for r in self._rows if r.vehicle_id != vehicle_id]
        state.enabled = False

    def refresh(self) -> None:
        """Reads due opt-ins and seeds unseeded vehicles from stored rows. Writer thread."""
        now = time.monotonic()
        with self._lock:
            due = [vid for vid, st in self._vehicles.items()
                   if st.enabled is None or st.checked_at is None
                   or (st.enabled and not st.seeded)
                   or now - st.checked_at >= ENABLED_RECHECK_SECONDS]
            unseeded = {vid for vid in due if not self._vehicles[vid].seeded}
        if not due:
            return
        db = self._session_factory()
        try:
            info = {
                vid: (db_id, bool(flag))
                for vid, db_id, flag in db.query(
                    models_db.Vehicle.vehicle_id, models_db.Vehicle.id,
                    models_db.Vehicle.enable_metric_history,
                ).filter(models_db.Vehicle.vehicle_id.in_(due)).all()
            }
            seed_fks = [info[vid][0] for vid in unseeded if vid in info and info[vid][1]]
            nonzero: dict[int, set] = {}
            last_rows: dict[int, list] = {}
            if seed_fks:
                newest = (
                    db.query(models.MetricSample.vehicle_id_fk.label("fk"),
                             models.MetricSample.metric.label("metric"),
                             func.max(models.MetricSample.timestamp).label("ts"))
                    .filter(models.MetricSample.vehicle_id_fk.in_(seed_fks))
                    .group_by(models.MetricSample.vehicle_id_fk, models.MetricSample.metric)
                    .subquery()
                )
                for fk, metric, ts, value in (
                    db.query(models.MetricSample.vehicle_id_fk, models.MetricSample.metric,
                             models.MetricSample.timestamp, models.MetricSample.value)
                    .join(newest, and_(models.MetricSample.vehicle_id_fk == newest.c.fk,
                                       models.MetricSample.metric == newest.c.metric,
                                       models.MetricSample.timestamp == newest.c.ts))
                    .all()
                ):
                    last_rows.setdefault(fk, []).append((metric, as_utc(ts), value))
                for fk, metric in (
                    db.query(models.MetricDaily.vehicle_id_fk, models.MetricDaily.metric)
                    .filter(models.MetricDaily.vehicle_id_fk.in_(seed_fks),
                            models.MetricDaily.metric.in_(ZERO_NEEDS_HISTORY),
                            or_(models.MetricDaily.min_value != 0, models.MetricDaily.max_value != 0))
                    .distinct().all()
                ):
                    nonzero.setdefault(fk, set()).add(metric)
        except Exception as e:
            if is_db_unavailable(e):
                log_db_unavailable(logger, "metric history", e)
            else:
                logger.error(f"Metric history: could not read the vehicles' opt-in: {e}", exc_info=True)
            return
        finally:
            db.close()
        with self._lock:
            for vid in due:
                state = self._vehicles.get(vid)
                if state is None:
                    continue
                if vid not in info:
                    # Not registered (any more): nothing of it may be written.
                    self._vehicles.pop(vid, None)
                    self._rows = [r for r in self._rows if r.vehicle_id != vid]
                    self._ends = [e for e in self._ends if e[0] != vid]
                    continue
                db_id, enabled = info[vid]
                if state.db_id is not None and state.db_id != db_id:
                    # Deleted and registered again: the old one's state is not its.
                    self._vehicles.pop(vid, None)
                    self._rows = [r for r in self._rows if r.vehicle_id != vid]
                    self._ends = [e for e in self._ends if e[0] != vid]
                    continue
                state.db_id = db_id
                self._apply_enabled(vid, state, enabled, now)
                if enabled and not state.seeded and vid in unseeded:
                    state.nonzero |= nonzero.get(db_id, set())
                    self._seed_from_stored(state, last_rows.get(db_id, []))
                    state.seeded = True

    @staticmethod
    def _seed_from_stored(state: _VehicleState, rows: list) -> None:
        """Under the lock. Resume each metric from its last stored row unless heard live."""
        for metric, ts, value in rows:
            if metric not in METRICS:
                continue
            ms = state.metrics.get(metric)
            if ms is None:
                ms = state.metrics[metric] = _MetricState()
            if ms.written_at is not None:
                continue
            ms.written_at = ts
            ms.written_value = value
            if ms.value is None:
                ms.value = value

    def forget(self, *vehicle_ids: Optional[str]) -> None:
        """A vehicle deleted or renamed: its held values must not reach the next one."""
        with self._lock:
            gone = {v.upper() for v in vehicle_ids if v}
            for vehicle_id in gone:
                self._vehicles.pop(vehicle_id, None)
            self._rows = [r for r in self._rows if r.vehicle_id not in gone]
            self._ends = [e for e in self._ends if e[0] not in gone]

    # ----------------------------------------------------------- the writer

    def flush(self) -> int:
        """Write every pending row in one transaction. Returns the number written."""
        with self._flush_lock:
            return self._flush()

    def _flush(self) -> int:
        with self._lock:
            rows, self._rows = self._rows, []
            ends, self._ends = self._ends, []
            taken = (rows, ends, dict(self._vehicles))
        if not rows and not ends:
            return 0
        db = self._session_factory()
        try:
            ids = {r.vehicle_id for r in rows} | {e[0] for e in ends}
            found = {}
            zones = {}
            disabled = set()
            for vehicle_id, db_id, tz_name, enabled in (
                db.query(models_db.Vehicle.vehicle_id, models_db.Vehicle.id, models_db.User.timezone,
                         models_db.Vehicle.enable_metric_history)
                .outerjoin(models_db.User, models_db.User.id == models_db.Vehicle.owner_id)
                .filter(models_db.Vehicle.vehicle_id.in_(ids)).all()
            ):
                found[vehicle_id] = db_id
                zones[db_id] = owner_zone(tz_name)
                if not enabled:
                    disabled.add(vehicle_id)
            valid = self._check_identity(ids, found) - disabled
            if disabled:
                now = time.monotonic()
                with self._lock:
                    for vehicle_id in disabled:
                        state = self._vehicles.get(vehicle_id)
                        if state is not None:
                            self._apply_enabled(vehicle_id, state, False, now)
            rows = [r for r in rows if r.vehicle_id in valid]
            ends = [e for e in ends if e[0] in valid]
            if not rows and not ends:
                return 0
            if rows:
                db.bulk_insert_mappings(models.MetricSample, [
                    {"vehicle_id_fk": found[r.vehicle_id], "metric": r.metric,
                     "timestamp": r.timestamp, "value": r.value, "ends_line": r.ends_line}
                    for r in rows
                ])
                self._update_daily(db, rows, found, zones)
            for vehicle_id, metric, timestamp in ends:
                db.query(models.MetricSample).filter(
                    models.MetricSample.vehicle_id_fk == found[vehicle_id],
                    models.MetricSample.metric == metric,
                    models.MetricSample.timestamp == timestamp,
                ).update({models.MetricSample.ends_line: True}, synchronize_session=False)
            db.commit()
            self._written += len(rows)
            return len(rows)
        except Exception as e:
            db.rollback()
            if is_db_unavailable(e):
                self._take_back(*taken)
                log_db_unavailable(logger, "metric history", e)
                return 0
            with self._lock:
                self._dropped += len(rows)
            logger.error(f"Metric history: could not write {len(rows)} row(s): {e}", exc_info=True)
            return 0
        finally:
            db.close()

    def _take_back(self, rows: list, ends: list, vehicles: dict) -> None:
        """Hold a batch the database was not there for until the next flush. Rows of a
        vehicle forgotten or switched off meanwhile stay gone."""
        with self._lock:
            def current(vehicle_id):
                state = self._vehicles.get(vehicle_id)
                return state is not None and state is vehicles.get(vehicle_id) and state.enabled is not False

            self._rows = [r for r in rows if current(r.vehicle_id)] + self._rows
            self._ends = [e for e in ends if current(e[0])] + self._ends
            for held in (self._rows, self._ends):
                overflow = len(held) - MAX_PENDING_ROWS
                if overflow > 0:
                    del held[:overflow]
                    self._dropped += overflow

    def _check_identity(self, ids: set, found: dict) -> set:
        """The ids whose rows may be written: registered, and still the same vehicle row."""
        valid = set()
        with self._lock:
            for vehicle_id in ids:
                db_id = found.get(vehicle_id)
                state = self._vehicles.get(vehicle_id)
                if db_id is None:
                    self._vehicles.pop(vehicle_id, None)
                    continue
                if state is not None:
                    if state.db_id is None:
                        state.db_id = db_id
                    elif state.db_id != db_id:
                        self._vehicles.pop(vehicle_id, None)
                        continue
                valid.add(vehicle_id)
        return valid

    @staticmethod
    def _update_daily(db, rows: list, found: dict, zones: Optional[dict] = None) -> None:
        # A day is the owner's calendar day in their profile's time zone.
        zones = zones or {}
        groups: dict[tuple, list] = {}
        for r in rows:
            fk = found[r.vehicle_id]
            day = as_utc(r.timestamp).astimezone(zones.get(fk, _UTC)).date()
            key = (fk, r.metric, day)
            groups.setdefault(key, []).append(r)
        vehicle_fks = {k[0] for k in groups}
        days = {k[2] for k in groups}
        existing = {
            (d.vehicle_id_fk, d.metric, d.day): d
            for d in db.query(models.MetricDaily).filter(
                models.MetricDaily.vehicle_id_fk.in_(vehicle_fks),
                models.MetricDaily.day.in_(days),
            ).all()
        }
        for key, group in groups.items():
            values = [r.value for r in group]
            last = max(group, key=lambda r: r.timestamp)
            daily = existing.get(key)
            if daily is None:
                db.add(models.MetricDaily(
                    vehicle_id_fk=key[0], metric=key[1], day=key[2],
                    min_value=min(values), max_value=max(values),
                    sum_value=sum(values), sample_count=len(values),
                    last_value=last.value, last_at=last.timestamp,
                ))
                continue
            daily.min_value = min(daily.min_value, *values)
            daily.max_value = max(daily.max_value, *values)
            daily.sum_value += sum(values)
            daily.sample_count += len(values)
            if as_utc(last.timestamp) >= as_utc(daily.last_at):
                daily.last_value = last.value
                daily.last_at = last.timestamp

    def start(self) -> None:
        if not settings.METRIC_HISTORY_ENABLED or self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="metric-history-writer", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Writes what is pending, then ends the writer. Blocks; call off the event loop."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=30)
            self._thread = None
        try:
            self.tick(final=True)
        except Exception as e:
            logger.error(f"Metric history: final pass failed: {e}", exc_info=True)
        self.flush()

    def _run(self) -> None:
        while not self._stop.wait(settings.METRIC_HISTORY_FLUSH_SECONDS):
            try:
                self.refresh()
                self.tick()
                self.flush()
            except Exception as e:
                logger.error(f"Metric history writer pass failed: {e}", exc_info=True)

    def stats(self) -> dict:
        with self._lock:
            return {"vehicles": len(self._vehicles), "pending": len(self._rows),
                    "written": self._written, "dropped": self._dropped}


metric_recorder = MetricRecorder()
