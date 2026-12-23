"""What this process keeps in memory about a vehicle, and who has to let go of it.

An id is free again once its row is gone, so nothing held under it may reach the next
vehicle. Every path that removes, renames or re-secures a vehicle calls one function
here. Called by crud after the commit; never raises, and imports late because these
modules import crud themselves.
"""
import logging
from typing import Iterable, Optional

logger = logging.getLogger(__name__)


def _each(vehicle_ids: Iterable[Optional[str]], actions) -> None:
    for vehicle_id in {v.upper() for v in vehicle_ids if v}:
        for action in actions:
            try:
                action(vehicle_id)
            except Exception as e:
                logger.error(f"In-memory state of {vehicle_id} not cleared by {action!r}: {e}", exc_info=True)


def forget(*vehicle_ids: Optional[str], reason: str = "vehicle removed") -> None:
    """The vehicles were deleted, or their ids given up."""
    from app.connection_manager import manager
    from app.metrics_manager import metrics_manager
    from app.mqtt_metrics_subscriber import mqtt_metrics_subscriber
    from app.services.charge_logger.charge_manager import charge_manager
    from app.services.event_logger.event_manager import event_manager
    from app.services.login_rejections import login_rejection_watch
    from app.services.metric_history.recorder import metric_recorder
    from app.utils import mqtt_topic_auth

    # The owner check first: from here on no message of the old vehicle gets in.
    _each(vehicle_ids, (mqtt_topic_auth.forget, charge_manager.forget, event_manager.forget,
                        metric_recorder.forget, metrics_manager.forget, mqtt_metrics_subscriber.forget,
                        login_rejection_watch.forget))
    manager.disconnect_vehicles_threadsafe(vehicle_ids, reason)


def settings_changed(vehicle_id: str) -> None:
    """The charge-logging switch may have moved."""
    from app.services.charge_logger.charge_manager import charge_manager
    from app.services.event_logger.event_manager import event_manager

    _each((vehicle_id,), (charge_manager.invalidate, event_manager.invalidate))


def disconnect_v2(*vehicle_ids: Optional[str], reason: str) -> None:
    """The credentials a V2 connection was let in with no longer hold."""
    from app.connection_manager import manager
    from app.services.login_rejections import login_rejection_watch

    # What was refused with the old password says nothing about the new one.
    _each(vehicle_ids, (login_rejection_watch.forget,))
    manager.disconnect_vehicles_threadsafe(vehicle_ids, reason)
