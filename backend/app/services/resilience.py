"""Provider resilience: bounded calls, stale-while-error, circuit breaking.

Every external enrichment in this platform is *optional* — the analysis pipeline
must complete whether or not abuse.ch, VirusTotal or the news feeds answer. The
original code had the right instinct (`try/except` returning an error dict) but
three properties were missing, and all three showed up in production:

1. **No bound on how long a dead provider can hold a request.** A sync endpoint
   with a 60 s read timeout occupies a worker thread for a minute per call; a
   page that polls it turns one dead provider into a stalled console. Calls are
   now bounded by a short connect budget and a shorter total budget.
2. **A failing provider was retried on every single request.** With no memory of
   the failure, the platform paid the full timeout again and again — the classic
   thundering-herd against something already known to be down. A circuit breaker
   now opens after a small number of consecutive failures and fails fast for a
   cooldown, then admits one probe (half-open) before closing again.
3. **A transient blip blanked the screen.** Data that was good ten minutes ago
   is still useful; serving it marked `stale` is honest and keeps the console
   populated. Stale data is always labelled, never passed off as fresh.

Nothing here is provider-specific, so the breaker states can be reported as one
readiness panel (`/api/v1/operations/readiness`) instead of each screen inventing
its own error copy.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, TypeVar

logger = logging.getLogger("smahg.resilience")

T = TypeVar("T")

CLOSED = "closed"
OPEN = "open"
HALF_OPEN = "half_open"


@dataclass
class BreakerSnapshot:
    name: str
    state: str
    consecutive_failures: int
    opened_at: float | None
    cooldown_s: float
    last_error: str
    total_calls: int
    total_failures: int
    total_short_circuits: int
    last_success_at: float | None

    def as_dict(self) -> dict[str, Any]:
        now = time.time()
        retry_in = (
            max(0.0, round(self.cooldown_s - (now - self.opened_at), 1))
            if self.state == OPEN and self.opened_at
            else 0.0
        )
        return {
            "name": self.name,
            "state": self.state,
            "consecutive_failures": self.consecutive_failures,
            "last_error": self.last_error,
            "retry_in_s": retry_in,
            "total_calls": self.total_calls,
            "total_failures": self.total_failures,
            "short_circuits": self.total_short_circuits,
            "last_success_at": self.last_success_at,
        }


class CircuitBreaker:
    """Counts consecutive failures and stops calling a provider that is down.

    Thread-safe: enrichment calls run on the threadpool and on background
    workers, so state transitions must be atomic.
    """

    def __init__(
        self,
        name: str,
        *,
        failure_threshold: int = 3,
        cooldown_s: float = 60.0,
        success_threshold: int = 1,
    ) -> None:
        self.name = name
        self.failure_threshold = max(1, failure_threshold)
        self.cooldown_s = max(1.0, cooldown_s)
        self.success_threshold = max(1, success_threshold)
        self._lock = threading.Lock()
        self._state = CLOSED
        self._failures = 0
        self._successes = 0
        self._opened_at: float | None = None
        self._last_error = ""
        self._calls = 0
        self._total_failures = 0
        self._short_circuits = 0
        self._last_success_at: float | None = None

    # -- state ---------------------------------------------------------------
    @property
    def state(self) -> str:
        with self._lock:
            self._maybe_half_open()
            return self._state

    def _maybe_half_open(self) -> None:
        """Admit a single probe once the cooldown has elapsed."""
        if self._state == OPEN and self._opened_at is not None:
            if time.time() - self._opened_at >= self.cooldown_s:
                self._state = HALF_OPEN
                self._successes = 0

    def snapshot(self) -> BreakerSnapshot:
        with self._lock:
            self._maybe_half_open()
            return BreakerSnapshot(
                name=self.name,
                state=self._state,
                consecutive_failures=self._failures,
                opened_at=self._opened_at,
                cooldown_s=self.cooldown_s,
                last_error=self._last_error,
                total_calls=self._calls,
                total_failures=self._total_failures,
                total_short_circuits=self._short_circuits,
                last_success_at=self._last_success_at,
            )

    # -- decisions -----------------------------------------------------------
    def allow(self) -> bool:
        with self._lock:
            self._maybe_half_open()
            if self._state == OPEN:
                self._short_circuits += 1
                return False
            return True

    def record_success(self) -> None:
        with self._lock:
            self._calls += 1
            self._last_success_at = time.time()
            if self._state == HALF_OPEN:
                self._successes += 1
                if self._successes >= self.success_threshold:
                    self._state = CLOSED
                    self._failures = 0
                    self._opened_at = None
                    self._last_error = ""
            else:
                self._failures = 0

    def record_failure(self, error: str) -> None:
        with self._lock:
            self._calls += 1
            self._total_failures += 1
            self._failures += 1
            self._last_error = error[:300]
            if self._state == HALF_OPEN or self._failures >= self.failure_threshold:
                self._state = OPEN
                self._opened_at = time.time()
                logger.warning(
                    "circuit %s opened after %d consecutive failure(s): %s",
                    self.name,
                    self._failures,
                    self._last_error,
                )

    def reset(self) -> None:
        with self._lock:
            self._state = CLOSED
            self._failures = 0
            self._successes = 0
            self._opened_at = None
            self._last_error = ""

    # -- call ----------------------------------------------------------------
    def call(self, fn: Callable[[], T], *, what: str = "call") -> T:
        """Run `fn`, raising `ProviderUnavailable` when the breaker is open.

        The caller decides how to degrade; this only guarantees that a provider
        already known to be down cannot hold a worker thread.
        """
        if not self.allow():
            raise ProviderUnavailable(
                f"{self.name} is unavailable ({what}); circuit open, "
                f"retry in {self.snapshot().as_dict()['retry_in_s']}s"
            )
        try:
            result = fn()
        except Exception as exc:  # noqa: BLE001 - recorded, then re-raised
            self.record_failure(f"{type(exc).__name__}: {exc}")
            raise
        self.record_success()
        return result


class ProviderUnavailable(RuntimeError):
    """Raised instead of calling a provider whose circuit is open."""


# ── Registry ──────────────────────────────────────────────────────────────────
_breakers: dict[str, CircuitBreaker] = {}
_registry_lock = threading.Lock()


def breaker(name: str, *, failure_threshold: int = 3, cooldown_s: float = 60.0) -> CircuitBreaker:
    """Return the process-wide breaker for `name`, creating it on first use."""
    with _registry_lock:
        existing = _breakers.get(name)
        if existing is not None:
            return existing
        created = CircuitBreaker(name, failure_threshold=failure_threshold, cooldown_s=cooldown_s)
        _breakers[name] = created
        return created


def all_breakers() -> list[dict[str, Any]]:
    with _registry_lock:
        return [b.snapshot().as_dict() for b in sorted(_breakers.values(), key=lambda x: x.name)]


def reset_all() -> None:
    with _registry_lock:
        for b in _breakers.values():
            b.reset()


@dataclass
class StaleCache:
    """Single-slot TTL cache that keeps serving the last good value on failure.

    Deliberately tiny: one payload per provider, because the callers page over
    the same pull rather than caching per query.
    """

    ttl_s: float
    max_stale_s: float = 6 * 3600
    value: Any = None
    at: float = 0.0
    stale: bool = field(default=False, init=False)

    def fresh(self) -> bool:
        return self.value is not None and (time.time() - self.at) < self.ttl_s

    def usable_stale(self) -> bool:
        return self.value is not None and (time.time() - self.at) < self.max_stale_s

    def get(self) -> Any:
        return self.value

    def set(self, value: Any) -> None:
        self.value = value
        self.at = time.time()
        self.stale = False

    def age_s(self) -> float:
        return 0.0 if not self.at else round(time.time() - self.at, 1)
