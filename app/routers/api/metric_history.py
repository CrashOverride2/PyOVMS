"""Metric history API. Read-only, so the session cookie is accepted beside the API key."""
import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app import crud
from app.config import settings
from app.database import get_db
from app.models import db as models_db
from app.services import support_mode
from app.services.charge_logger.security import get_current_user
from app.services.metric_history import query
from app.services.metric_history.definitions import METRICS
from app.services.metric_history.recorder import owner_zone

router = APIRouter(prefix="/vehicles/{vehicle_module_id}/history", tags=["Metric History API"])

MAX_RANGE_DAYS = 3660

# Bounds keep the timedelta arithmetic away from datetime.min/max.
EARLIEST = datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc)
LATEST = datetime.datetime(9000, 1, 1, tzinfo=datetime.timezone.utc)


def _authorized_vehicle(db: Session, user: models_db.User, vehicle_module_id: str,
                        request: Request) -> models_db.Vehicle:
    vehicle = crud.vehicle.get_vehicle_by_vehicle_id(db, vehicle_module_id[:32].upper())
    # Missing and not-yours are one answer.
    if vehicle is None or not support_mode.check_vehicle_access(
            user, vehicle, kind="api", ip=request.client.host if request.client else None):
        raise HTTPException(status_code=404, detail="vehicle_not_found")
    return vehicle


@router.get("")
def list_history_metrics(
    vehicle_module_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: models_db.User = Depends(get_current_user),
):
    """The recordable metrics, which have data for this vehicle, and the retention."""
    vehicle = _authorized_vehicle(db, current_user, vehicle_module_id, request)
    recorded = set(query.available_metrics(db, vehicle.id))
    return {
        "vehicle_id": vehicle.vehicle_id,
        "enabled": settings.METRIC_HISTORY_ENABLED,
        "recording": settings.METRIC_HISTORY_ENABLED and bool(vehicle.enable_metric_history),
        "retention_days": settings.METRIC_HISTORY_RETENTION_DAYS,
        "daily_retention_days": settings.METRIC_HISTORY_DAILY_RETENTION_DAYS,
        "metrics": [
            {"key": key, "unit": d.unit, "group": d.group, "recorded": key in recorded}
            for key, d in METRICS.items()
        ],
    }


@router.get("/{metric}")
def get_metric_history(
    vehicle_module_id: str,
    metric: str,
    request: Request,
    from_: Optional[datetime.datetime] = Query(None, alias="from",
                                               description="Start (ISO 8601). Default: 24 h before `to`."),
    to: Optional[datetime.datetime] = Query(None, description="End (ISO 8601). Default: now."),
    max_points: int = Query(query.DEFAULT_MAX_POINTS, ge=10, le=query.MAX_POINTS_LIMIT),
    db: Session = Depends(get_db),
    current_user: models_db.User = Depends(get_current_user),
):
    """One metric over a range, as a step line.

    `raw`: `[time, value]` points, `[time, null]` marks a gap; `entered_at` is the time
    of the reading carried in at `from`. `daily` (past the raster's retention):
    `[day, mean, min, max]` per owner's calendar day in `timezone`.
    """
    if metric not in METRICS:
        raise HTTPException(status_code=404, detail="metric_not_recorded")
    vehicle = _authorized_vehicle(db, current_user, vehicle_module_id, request)

    now = datetime.datetime.now(datetime.timezone.utc)
    end = query._as_utc(to) if to else now
    if not EARLIEST <= end <= LATEST:
        raise HTTPException(status_code=422, detail="time_out_of_range")
    start = query._as_utc(from_) if from_ else end - datetime.timedelta(hours=24)
    if not EARLIEST <= start <= LATEST:
        raise HTTPException(status_code=422, detail="time_out_of_range")
    if start >= end:
        raise HTTPException(status_code=422, detail="from_must_be_before_to")
    if (end - start).days > MAX_RANGE_DAYS:
        raise HTTPException(status_code=422, detail="range_too_long")
    owner = vehicle.owner
    return query.read_series(db, vehicle.id, metric, start, end, max_points=max_points,
                             zone=owner_zone(owner.timezone if owner else None))
