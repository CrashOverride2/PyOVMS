"""Metric history tables: the `metric_samples` raster and the `metric_daily` aggregates.

No ORM relationship to `Vehicle`: a delete-orphan cascade would load every row. The
`before_delete` listener below deletes them in bulk (SQLite does not enforce the FK).
"""
from sqlalchemy import (BigInteger, Boolean, Column, Date, DateTime, Float, ForeignKey, Index, Integer,
                        String, delete, event)
from sqlalchemy.sql import false as sa_false

from app.database import Base
from app.models.db import Vehicle

# SQLite only autoincrements an INTEGER PRIMARY KEY.
_BIG_ID = BigInteger().with_variant(Integer(), "sqlite")


class MetricSample(Base):
    __tablename__ = "metric_samples"

    id = Column(_BIG_ID, primary_key=True, autoincrement=True)
    vehicle_id_fk = Column(
        Integer,
        ForeignKey("vehicles.id", name="fk_metric_samples_vehicle_id_fk_vehicles", ondelete="CASCADE"),
        nullable=False,
    )
    metric = Column(String(32), nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False)
    value = Column(Float, nullable=False)
    # The vehicle was not heard after this row; the line breaks here.
    ends_line = Column(Boolean, nullable=False, default=False, server_default=sa_false())

    __table_args__ = (
        Index("ix_metric_samples_vehicle_metric_ts", "vehicle_id_fk", "metric", "timestamp"),
        # For the retention purge.
        Index("ix_metric_samples_timestamp", "timestamp"),
    )


class MetricDaily(Base):
    __tablename__ = "metric_daily"

    vehicle_id_fk = Column(
        Integer,
        ForeignKey("vehicles.id", name="fk_metric_daily_vehicle_id_fk_vehicles", ondelete="CASCADE"),
        primary_key=True,
    )
    metric = Column(String(32), primary_key=True)
    day = Column(Date, primary_key=True)

    min_value = Column(Float, nullable=False)
    max_value = Column(Float, nullable=False)
    # Mean over kept samples, not time-weighted.
    sum_value = Column(Float, nullable=False)
    sample_count = Column(Integer, nullable=False)
    last_value = Column(Float, nullable=False)
    last_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index("ix_metric_daily_day", "day"),
    )


@event.listens_for(Vehicle, "before_delete")
def _delete_metric_history(mapper, connection, target):
    if target.id is None:
        return
    connection.execute(delete(MetricSample).where(MetricSample.vehicle_id_fk == target.id))
    connection.execute(delete(MetricDaily).where(MetricDaily.vehicle_id_fk == target.id))
