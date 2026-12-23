"""An e-mail address receives a vehicle's notifications only once its reader agreed.

A new address gets one mail with a link, and the dispatcher skips the row until the
button behind the link is pressed (mail scanners open every link they find). The link
carries a signed token (row, address); nothing is stored for it.
"""
import logging
from typing import Optional, Tuple

from fastapi import Request
from itsdangerous import BadSignature, URLSafeTimedSerializer

from sqlalchemy.orm import Session

from app import crud, notifications
from app.config import settings
from app.models import db as models_db
from app.security_manager import _SlidingWindow
from app.utils.urls import external_url_for

logger = logging.getLogger(__name__)

VALID_DAYS = 7

_serializer = URLSafeTimedSerializer(settings.SECRET_KEY_JWT, salt="email-notification-target")

# The confirmation is itself a mail to an unconfirmed address, so it is limited.
_mails_per_user = _SlidingWindow(limit=10, window=24 * 3600)
_mails_per_address = _SlidingWindow(limit=3, window=24 * 3600)


class TooManyConfirmations(Exception):
    """This account, or this address, has had its share of confirmation mails."""


def reset_limits() -> None:
    """For the tests."""
    _mails_per_user._events.clear()
    _mails_per_address._events.clear()


def add_target(
    db: Session, request: Request, user: models_db.User, vehicle: models_db.Vehicle,
    address: str, locale: str,
) -> Tuple[models_db.PushSubscription, bool]:
    """Store the address and ask its reader. Adding an unconfirmed one again asks again.

    Returns the row and whether nothing stands in the way of its confirmation: False means
    the mail was not accepted for sending.
    """
    existing = crud.push_subscription.find_email_target(db, vehicle.id, address)
    if existing is not None and existing.confirmed:
        return existing, True
    if not (_mails_per_user.allow(user.id) and _mails_per_address.allow(address.lower())):
        logger.warning(f"Too many confirmation mails asked for by {user.username}; none sent.")
        raise TooManyConfirmations
    target = crud.push_subscription.add_manual_email(db, vehicle.id, address)
    db.commit()
    db.refresh(target)
    link = external_url_for(request, "ui_confirm_email_target", token=make_token(target.id, address))
    accepted = notifications.send_email_target_confirmation(
        address, vehicle.vehicle_id, link, VALID_DAYS, locale)
    return target, accepted


def make_token(subscription_id: int, address: str) -> str:
    return _serializer.dumps([subscription_id, address])


def read_token(token: str) -> Optional[Tuple[int, str]]:
    """(subscription id, address), or None for a forged or expired token."""
    try:
        subscription_id, address = _serializer.loads(token, max_age=VALID_DAYS * 86400)
    except (BadSignature, ValueError, TypeError):
        return None
    return subscription_id, address
