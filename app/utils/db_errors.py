"""Telling "the database is away" from "this write is wrong".

A row the database refuses will be refused again. A database that is restarting, or a
locked SQLite file, takes the same write a moment later, and a module says most things
only once.
"""
import logging
import threading
import time

from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

_LOG_INTERVAL_SECONDS = 30.0
_logged_at: dict[str, float] = {}
_suppressed: dict[str, int] = {}
_lock = threading.Lock()


def is_db_unavailable(error: BaseException) -> bool:
    """Whether the same statement may succeed later, unchanged."""
    if isinstance(error, (OperationalError, InterfaceError, PoolTimeoutError)):
        return True
    return isinstance(error, DBAPIError) and bool(error.connection_invalidated)


def log_db_unavailable(logger: logging.Logger, what: str, error: BaseException) -> None:
    """One line without a traceback, at most every 30 s per `what`: a constant of the call
    site, never a vehicle id or a topic."""
    now = time.monotonic()
    with _lock:
        last = _logged_at.get(what)
        if last is not None and now - last < _LOG_INTERVAL_SECONDS:
            _suppressed[what] = _suppressed.get(what, 0) + 1
            return
        _logged_at[what] = now
        more = _suppressed.pop(what, 0)
    reason = str(getattr(error, "orig", None) or error).strip().splitlines()
    logger.error(
        f"Database unavailable: {what}: {reason[0] if reason else type(error).__name__}"
        f"{f' ({more} more since the last line)' if more else ''}")
