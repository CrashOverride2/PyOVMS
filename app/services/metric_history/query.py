"""Reading a series back for a chart, as a step line with `[time, None]` at gaps.

Ranges past the raster's retention are answered from the daily table; the raster is
thinned keeping first/min/max/last per bucket so peaks survive.
"""
import datetime
from typing import Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.utils.timestamps import as_utc
from . import models
from .definitions import METRICS

DEFAULT_MAX_POINTS = 500
MAX_POINTS_LIMIT = 2000


def gap_seconds() -> float:
    """Longer than this between two rows, and the vehicle was not heard in between."""
    return settings.METRIC_HISTORY_HEARTBEAT_SECONDS * 1.5 + settings.METRIC_HISTORY_MIN_INTERVAL_SECONDS


def _as_utc(ts: datetime.datetime) -> datetime.datetime:
    # SQLite hands back naive datetimes that are UTC; PostgreSQL aware ones.
    return as_utc(ts)


def _iso(ts: datetime.datetime) -> str:
    return _as_utc(ts).isoformat().replace("+00:00", "Z")


def raster_start(now: Optional[datetime.datetime] = None) -> datetime.datetime:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return now - datetime.timedelta(days=settings.METRIC_HISTORY_RETENTION_DAYS)


def _segments(rows: list, gap: float) -> list:
    """`(time, value, segment, ends_line)`; a new segment at every gap or `ends_line`.

    Computed before thinning, whose kept points may lie far apart without a real gap.
    """
    out = []
    segment = 0
    previous = None
    for ts, value, ends in rows:
        if previous is not None and (previous[1] or (ts - previous[0]).total_seconds() > gap):
            segment += 1
        out.append((ts, value, segment, ends))
        previous = (ts, ends)
    return out


def _thin(rows: list, max_points: int, start: datetime.datetime, end: datetime.datetime) -> list:
    """About `max_points` rows: per bucket first/min/max/last plus every segment edge."""
    if len(rows) <= max_points:
        return rows
    buckets = max(1, max_points // 4)
    span = (end - start).total_seconds() or 1.0
    by_bucket: dict[int, list] = {}
    for row in rows:
        index = min(buckets - 1, max(0, int((row[0] - start).total_seconds() / span * buckets)))
        by_bucket.setdefault(index, []).append(row)
    kept = []
    for index in sorted(by_bucket):
        bucket = by_bucket[index]
        chosen = {0, len(bucket) - 1,
                  min(range(len(bucket)), key=lambda i: bucket[i][1]),
                  max(range(len(bucket)), key=lambda i: bucket[i][1])}
        for i in range(1, len(bucket)):
            if bucket[i][2] != bucket[i - 1][2]:
                chosen.update((i - 1, i))
        kept.extend(bucket[i] for i in sorted(chosen))
    return kept


def _with_gaps(rows: list) -> list:
    """`[time, value]` points with `[time, None]` between segments and after a final `ends_line`."""
    points = []
    previous = None
    for ts, value, segment, ends in rows:
        if previous is not None and segment != previous[1]:
            points.append([_iso(previous[0] + datetime.timedelta(seconds=1)), None])
        points.append([_iso(ts), value])
        previous = (ts, segment, ends)
    if previous is not None and previous[2]:
        points.append([_iso(previous[0] + datetime.timedelta(seconds=1)), None])
    return points


def read_series(db: Session, vehicle_db_id: int, metric: str,
                start: datetime.datetime, end: datetime.datetime,
                max_points: int = DEFAULT_MAX_POINTS,
                zone: Optional[datetime.tzinfo] = None) -> dict:
    """`zone` is the owner's; daily rows are their calendar days."""
    start, end = _as_utc(start), _as_utc(end)
    zone = zone or datetime.timezone.utc
    definition = METRICS[metric]
    result = {"metric": metric, "unit": definition.unit,
              "from": _iso(start), "to": _iso(end)}

    if start < raster_start() - datetime.timedelta(days=1):
        rows = (
            db.query(models.MetricDaily)
            .filter(models.MetricDaily.vehicle_id_fk == vehicle_db_id,
                    models.MetricDaily.metric == metric,
                    models.MetricDaily.day >= start.astimezone(zone).date(),
                    models.MetricDaily.day <= end.astimezone(zone).date())
            .order_by(models.MetricDaily.day)
            .all()
        )
        points = []
        previous_day = None
        for d in rows:
            if previous_day is not None and (d.day - previous_day).days > 1:
                points.append([(previous_day + datetime.timedelta(days=1)).isoformat(), None, None, None])
            points.append([d.day.isoformat(), round(d.sum_value / d.sample_count, 3),
                           d.min_value, d.max_value])
            previous_day = d.day
        result.update(resolution="daily", timezone=str(getattr(zone, "key", "UTC")), points=points)
        return result

    # The row before the range: where the step line enters it.
    before = (
        db.query(models.MetricSample.timestamp, models.MetricSample.value,
                 models.MetricSample.ends_line)
        .filter(models.MetricSample.vehicle_id_fk == vehicle_db_id,
                models.MetricSample.metric == metric,
                models.MetricSample.timestamp < start)
        .order_by(models.MetricSample.timestamp.desc())
        .first()
    )
    rows = (
        db.query(models.MetricSample.timestamp, models.MetricSample.value,
                 models.MetricSample.ends_line)
        .filter(models.MetricSample.vehicle_id_fk == vehicle_db_id,
                models.MetricSample.metric == metric,
                models.MetricSample.timestamp >= start,
                models.MetricSample.timestamp <= end)
        .order_by(models.MetricSample.timestamp)
        .all()
    )
    rows = [(_as_utc(ts), value, bool(ends)) for ts, value, ends in rows]
    gap = gap_seconds()
    entered_at = None
    if before is not None and not before[2]:
        before_ts = _as_utc(before[0])
        first_ts = rows[0][0] if rows else end
        if (first_ts - before_ts).total_seconds() <= gap:
            rows.insert(0, (start, before[1], False))
            # The actual time of the reading carried in at `from`.
            entered_at = _iso(before_ts)
    rows = _thin(_segments(rows, gap), max(4, min(max_points, MAX_POINTS_LIMIT)), start, end)
    result.update(resolution="raw", gap_seconds=gap, entered_at=entered_at,
                  points=_with_gaps(rows))
    return result


def available_metrics(db: Session, vehicle_db_id: int) -> list[str]:
    """The recorded metrics that have at least one daily row, in definition order."""
    present = {
        m for (m,) in db.query(models.MetricDaily.metric)
        .filter(models.MetricDaily.vehicle_id_fk == vehicle_db_id)
        .distinct().all()
    }
    return [m for m in METRICS if m in present]


def purge(db: Session, now: Optional[datetime.datetime] = None) -> int:
    """Retention: the raster after its days, the daily rows after theirs (0 = never)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    deleted = (
        db.query(models.MetricSample)
        .filter(models.MetricSample.timestamp < raster_start(now))
        .delete(synchronize_session=False)
    )
    if settings.METRIC_HISTORY_DAILY_RETENTION_DAYS > 0:
        cutoff = (now - datetime.timedelta(days=settings.METRIC_HISTORY_DAILY_RETENTION_DAYS)).date()
        deleted += (
            db.query(models.MetricDaily)
            .filter(models.MetricDaily.day < cutoff)
            .delete(synchronize_session=False)
        )
    db.commit()
    return deleted
