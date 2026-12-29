"""Shared per-process cooldowns for verification of the operator password."""
from collections import OrderedDict
from dataclasses import dataclass
import math
import time
from typing import Callable

from fastapi import HTTPException


@dataclass
class _Failures:
    count: int = 0
    last: float = 0
    until: float = 0

    def add(self, now, threshold):
        self.last = now
        self.count += 1
        if self.count >= threshold:
            delay = min(60, 2 ** min(6, self.count - threshold + 1))
            self.until = now + delay


class OperatorLimits:
    """One event loop per relay. Never await between checking a limit and updating it."""

    def __init__(self, *, client_limit=5, global_limit=40, clock=time.monotonic):
        self.client_limit = client_limit
        self.global_limit = global_limit
        self.clock = clock
        self._clients = OrderedDict()
        self._global = _Failures()

    def _expire(self, now):
        while self._clients:
            oldest = next(iter(self._clients.values()))
            if now - oldest.last < 300:
                break
            self._clients.popitem(last=False)
        if now - self._global.last >= 60:
            self._global = _Failures()

    def _check(self, now, client):
        until = max(self._global.until, client.until if client else 0)
        if now < until:
            delay = str(math.ceil(until - now))
            raise HTTPException(429, "try_later", headers={"Retry-After": delay, "Cache-Control": "no-store"})

    def verify(self, source: str, matches: Callable[[], bool]) -> bool:
        now = self.clock()
        self._expire(now)
        client = self._clients.get(source)
        self._check(now, client)
        if matches():
            self._clients.pop(source, None)
            return True

        if client is None:
            if len(self._clients) >= 1024:
                self._clients.popitem(last=False)
            client = self._clients[source] = _Failures()
        self._clients.move_to_end(source)
        client.add(now, self.client_limit)
        self._global.add(now, self.global_limit)
        self._check(now, client)
        return False
