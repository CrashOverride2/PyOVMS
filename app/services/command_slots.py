"""How many commands may wait for one vehicle's answer at a time.

Event loop only (both command routes await their answer there), hence no lock.
"""
from collections import Counter
from contextlib import contextmanager
from typing import Iterator

# Commands sent back to back by a person or an app stay well below this.
MAX_COMMANDS_IN_FLIGHT = 5
RETRY_AFTER_SECONDS = 20

_in_flight: Counter = Counter()


class TooManyCommands(Exception):
    """The vehicle already has MAX_COMMANDS_IN_FLIGHT commands waiting."""


@contextmanager
def command_slot(vehicle_id: str) -> Iterator[None]:
    """Hold one of the vehicle's slots; TooManyCommands if none is free."""
    key = vehicle_id.upper()
    if _in_flight[key] >= MAX_COMMANDS_IN_FLIGHT:
        raise TooManyCommands(key)
    _in_flight[key] += 1
    try:
        yield
    finally:
        _in_flight[key] -= 1
        if _in_flight[key] <= 0:
            del _in_flight[key]
