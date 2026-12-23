"""The pool the sends run on, with a share per owner: a lane (one owner) runs at most
`per_lane` jobs at a time, and the rest wait in the lane, holding no worker.
"""

import logging
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Deque, Dict, Hashable

logger = logging.getLogger(__name__)

# Jobs one lane may have waiting.
MAX_WAITING_PER_LANE = 400


class LanePool:
    """`workers` threads shared by any number of lanes. Jobs must not raise."""

    def __init__(self, workers: int, per_lane: int, max_waiting: int = MAX_WAITING_PER_LANE):
        self.workers = workers
        self.per_lane = max(1, per_lane)
        self.max_waiting = max_waiting
        self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ovms-fanout")
        self._cv = threading.Condition()
        self._active: Dict[Hashable, int] = {}
        self._waiting: Dict[Hashable, Deque[Callable[[], None]]] = {}
        self._closed = False
        self._dropped = 0
        self._running = 0

    def submit(self, lane: Hashable, job: Callable[[], None]) -> bool:
        """Never blocks. False when the pool is closed or the lane is full."""
        with self._cv:
            if self._closed:
                return False
            if self._active.get(lane, 0) >= self.per_lane:
                queue = self._waiting.setdefault(lane, deque())
                if len(queue) >= self.max_waiting:
                    self._dropped += 1
                    return False
                queue.append(job)
                return True
            self._active[lane] = self._active.get(lane, 0) + 1
            self._executor.submit(self._run, lane, job)
        return True

    def _run(self, lane: Hashable, job: Callable[[], None]) -> None:
        with self._cv:
            self._running += 1
        try:
            job()
        except Exception:
            logger.error("A fan-out job raised.", exc_info=True)
        with self._cv:
            self._running -= 1
            queue = self._waiting.get(lane)
            if queue:
                # Back through the executor, so another lane's queued job goes first.
                self._executor.submit(self._run, lane, queue.popleft())
                if not queue:
                    del self._waiting[lane]
                return
            self._active[lane] -= 1
            if not self._active[lane]:
                del self._active[lane]
            self._cv.notify_all()

    def shutdown(self, wait: bool = True, drain_timeout: float = 20.0) -> int:
        """Stop accepting and let what was accepted finish. Returns the jobs given up;
        running ones are always waited for."""
        with self._cv:
            self._closed = True
            if wait:
                deadline = time.monotonic() + drain_timeout
                while self._active and (left := deadline - time.monotonic()) > 0:
                    self._cv.wait(left)
            given_up = sum(len(queue) for queue in self._waiting.values())
            self._waiting.clear()
            if wait:
                # Handed to the executor but still without a thread.
                given_up += sum(self._active.values()) - self._running
        self._executor.shutdown(wait=wait, cancel_futures=wait)
        if given_up:
            logger.warning("Fan-out pool shut down with %d send(s) still waiting; they are lost.", given_up)
        return given_up

    def stats(self) -> dict:
        with self._cv:
            return {
                "workers": self.workers,
                "per_owner": self.per_lane,
                "active": sum(self._active.values()),
                "waiting": sum(len(queue) for queue in self._waiting.values()),
                "dropped": self._dropped,
            }
