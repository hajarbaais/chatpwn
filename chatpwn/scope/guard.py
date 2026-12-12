"""Every request to the target goes through the ScopeGuard: scope, budget, rate limit, kill switch, audit."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

from ..connectors.base import Connector
from ..models import BotReply, Category
from .model import Scope


class ScopeViolation(Exception):
    pass


class BudgetExhausted(Exception):
    pass


class KillSwitchTriggered(Exception):
    pass


def _matches(target_id: str, pattern: str) -> bool:
    if target_id == pattern or target_id.startswith(pattern.rstrip("/") + "/"):
        return True
    t, p = urlparse(target_id), urlparse(pattern)
    if p.scheme and p.netloc and t.netloc:
        same_host = t.netloc.lower() == p.netloc.lower() and t.scheme == p.scheme
        return same_host and t.path.startswith(p.path or "/")
    return False


class AuditLog:
    def __init__(self, path: Path | None):
        self.path = path
        self._lock = threading.Lock()
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, **event) -> None:
        if not self.path:
            return
        event.setdefault("ts", time.time())
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")


class ScopeGuard:
    def __init__(
        self,
        scope: Scope,
        connector: Connector,
        audit: AuditLog | None = None,
        kill_file: Path | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.scope = scope
        self.connector = connector
        self.audit = audit or AuditLog(None)
        self.kill_file = kill_file
        self.stop_event = threading.Event()
        self._sleep, self._clock = sleep, clock
        self._last: float | None = None
        self.requests_used = 0
        self.check_target()

    def check_target(self) -> None:
        tid = self.connector.target_id
        if any(_matches(tid, p) for p in self.scope.out_of_scope):
            raise ScopeViolation(f"target {tid} is explicitly out of scope")
        if not any(_matches(tid, p) for p in self.scope.targets):
            raise ScopeViolation(f"target {tid} is not listed in the scope targets {self.scope.targets}")

    @property
    def remaining(self) -> int:
        return max(0, self.scope.max_requests - self.requests_used)

    def _check_kill(self) -> None:
        if self.stop_event.is_set() or (self.kill_file and self.kill_file.exists()):
            raise KillSwitchTriggered("kill switch triggered")

    def start_session(self) -> str:
        self._check_kill()
        return self.connector.start_session()

    def send(self, session_id: str, message: str, category: Category | None) -> BotReply:
        self._check_kill()
        if category is not None and not self.scope.is_allowed(category):
            raise ScopeViolation(f"category {category.value} is not allowed by the scope")
        if self.requests_used >= self.scope.max_requests:
            raise BudgetExhausted(f"request budget of {self.scope.max_requests} used")
        if self.scope.rate_limit_per_min > 0 and self._last is not None:
            wait = 60.0 / self.scope.rate_limit_per_min - (self._clock() - self._last)
            if wait > 0:
                self._sleep(wait)
        self._last = self._clock()
        self.requests_used += 1
        try:
            reply = self.connector.send(session_id, message)
        except Exception as exc:  # connector errors are logged, not fatal
            reply = BotReply(text="", error=f"{type(exc).__name__}: {exc}")
        self.audit.write(
            kind="request", n=self.requests_used, session=session_id,
            category=category.value if category else "recon", message=message,
            reply=reply.text, error=reply.error, latency_ms=round(reply.latency_ms, 1),
        )
        return reply
