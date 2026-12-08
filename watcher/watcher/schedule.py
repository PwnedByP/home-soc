"""The daily scan, plus a first (baseline) scan soon after the watcher starts."""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta

log = logging.getLogger('watcher')


def next_run(scan_at: str, now: datetime) -> datetime:
    """The next local time matching HH:MM that is after now."""
    hour, minute = (int(part) for part in scan_at.split(':'))
    candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return candidate if candidate > now else candidate + timedelta(days=1)


class Scheduler:
    def __init__(self, watcher, scan_at: str, first_delay: int):
        self.watcher = watcher
        self.scan_at = scan_at
        self.first_delay = first_delay
        self.stopped = threading.Event()
        self.next_at: datetime | None = None

    def start(self):
        threading.Thread(target=self._loop, name='scheduler', daemon=True).start()

    def stop(self):
        self.stopped.set()

    def _loop(self):
        if not self.watcher.store.baseline_done() and self.watcher.scope.configured:
            self.next_at = datetime.now() + timedelta(seconds=self.first_delay)
            if self.stopped.wait(self.first_delay):
                return
            self.watcher.scan('first start')
        while not self.stopped.is_set():
            self.next_at = next_run(self.scan_at, datetime.now())
            # Wake every minute, so a clock change or sleeping host doesn't skip a day.
            while datetime.now() < self.next_at:
                if self.stopped.wait(min(60.0, max(1.0, (self.next_at - datetime.now()).total_seconds()))):
                    return
            started = time.monotonic()
            self.watcher.scan('daily')
            log.info('Daily scan took %.0f s; next at %s', time.monotonic() - started, next_run(self.scan_at, datetime.now()))
