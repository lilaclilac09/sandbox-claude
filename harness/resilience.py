"""Network and concurrency resilience controls (adapted from resilient-agent-client).

Implements:
- Bounded per-origin connection/FD pool (default max_sockets = 8) + global cap
- Decorrelated-jitter exponential backoff + sliding-window retry budget (10 / 60s)
- Per-origin Closed / Open / Half-Open circuit breaker (5 errors -> Open, ~618ms ref cooldown)
- Telemetry isolation (background telemetry frozen whenever any breaker is Open)
- Concurrency semaphore (24 agents queue cleanly, never stampede)
- 3-requeue rule for bounded failure recovery
"""

from __future__ import annotations

import collections
import http.client
import random
import threading
import time
import urllib.parse
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Deque, Dict, Iterator, Optional, Tuple


class FdCapExceededError(RuntimeError):
    """Raised when per-origin or global socket/FD cap is reached."""


class RetryBudgetExhaustedError(RuntimeError):
    """Raised when the sliding-window retry budget for an origin is exhausted."""


class BreakerOpenError(RuntimeError):
    """Raised when an origin's circuit breaker is Open (zero socket cost)."""


class RequeueLimitError(RuntimeError):
    """Raised when a job exceeds the 3-requeue rule."""


class BreakerState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ConnectionPool:
    """Bounded per-origin socket/FD cap with immediate teardown on error."""

    def __init__(self, max_per_origin: int = 8, max_global: int = 24) -> None:
        if max_per_origin < 1 or max_global < 1:
            raise ValueError("Pool caps must be positive")
        self.max_per_origin = max_per_origin
        self.max_global = max_global
        self._lock = threading.Lock()
        self._per_origin: Dict[str, int] = collections.defaultdict(int)
        self._global_active = 0
        self.peak_global = 0
        self.peak_per_origin: Dict[str, int] = collections.defaultdict(int)

    def active_for(self, origin: str) -> int:
        with self._lock:
            return self._per_origin[origin]

    def active_global(self) -> int:
        with self._lock:
            return self._global_active

    @contextmanager
    def acquire(self, origin: str) -> Iterator[None]:
        with self._lock:
            if self._per_origin[origin] >= self.max_per_origin:
                raise FdCapExceededError(
                    f"Per-origin FD cap ({self.max_per_origin}) reached for {origin}"
                )
            if self._global_active >= self.max_global:
                raise FdCapExceededError(f"Global FD cap ({self.max_global}) reached")
            self._per_origin[origin] += 1
            self._global_active += 1
            if self._global_active > self.peak_global:
                self.peak_global = self._global_active
            if self._per_origin[origin] > self.peak_per_origin[origin]:
                self.peak_per_origin[origin] = self._per_origin[origin]
        try:
            yield
        finally:
            with self._lock:
                self._per_origin[origin] = max(0, self._per_origin[origin] - 1)
                self._global_active = max(0, self._global_active - 1)


class RetryBudget:
    """Decorrelated-jitter exponential backoff with sliding-window budget."""

    def __init__(
        self,
        *,
        max_retries_per_window: int = 10,
        window_secs: float = 60.0,
        base_delay_secs: float = 0.25,
        cap_delay_secs: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        rng: Optional[random.Random] = None,
    ) -> None:
        self.max_retries_per_window = max_retries_per_window
        self.window_secs = window_secs
        self.base_delay_secs = base_delay_secs
        self.cap_delay_secs = cap_delay_secs
        self._clock = clock
        self._rng = rng or random.Random()
        self._lock = threading.Lock()
        self._timestamps: Dict[str, Deque[float]] = collections.defaultdict(collections.deque)
        self._last_sleep: Dict[str, float] = {}

    def _prune(self, origin: str, now: float) -> Deque[float]:
        dq = self._timestamps[origin]
        cutoff = now - self.window_secs
        while dq and dq[0] < cutoff:
            dq.popleft()
        return dq

    def remaining(self, origin: str) -> int:
        with self._lock:
            dq = self._prune(origin, self._clock())
            return max(0, self.max_retries_per_window - len(dq))

    def record_retry(self, origin: str) -> float:
        """Consume one retry slot and return decorrelated-jitter sleep seconds."""
        with self._lock:
            now = self._clock()
            dq = self._prune(origin, now)
            if len(dq) >= self.max_retries_per_window:
                raise RetryBudgetExhaustedError(
                    f"Retry budget exhausted ({self.max_retries_per_window}/{self.window_secs}s) for {origin}"
                )
            dq.append(now)
            prev = self._last_sleep.get(origin, self.base_delay_secs)
            upper = max(self.base_delay_secs, prev * 3.0)
            sleep = min(self.cap_delay_secs, self._rng.uniform(self.base_delay_secs, upper))
            self._last_sleep[origin] = sleep
            return sleep

    def reset_backoff(self, origin: str) -> None:
        with self._lock:
            self._last_sleep.pop(origin, None)


class CircuitBreaker:
    """Per-origin Closed / Open / Half-Open state machine."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        cooldown_secs: float = 0.618,
        clock: Callable[[], float] = time.monotonic,
        event_hook: Optional[Callable[[str, Dict[str, Any]], None]] = None,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown_secs = cooldown_secs
        self._clock = clock
        self._event_hook = event_hook
        self._lock = threading.Lock()
        self._states: Dict[str, BreakerState] = collections.defaultdict(lambda: BreakerState.CLOSED)
        self._failures: Dict[str, int] = collections.defaultdict(int)
        self._opened_at: Dict[str, float] = {}
        self._probe_in_flight: Dict[str, bool] = collections.defaultdict(bool)

    def _emit(self, origin: str, old: BreakerState, new: BreakerState, reason: str) -> None:
        if self._event_hook is not None:
            self._event_hook(
                "breaker_transition",
                {"origin": origin, "from": old.value, "to": new.value, "reason": reason},
            )

    def state(self, origin: str) -> BreakerState:
        with self._lock:
            st = self._states[origin]
            if st == BreakerState.OPEN:
                elapsed = self._clock() - self._opened_at.get(origin, 0.0)
                if elapsed >= self.cooldown_secs:
                    return BreakerState.HALF_OPEN
            return st

    def any_open(self) -> bool:
        with self._lock:
            now = self._clock()
            for origin, st in self._states.items():
                if st == BreakerState.OPEN and (now - self._opened_at.get(origin, 0.0)) < self.cooldown_secs:
                    return True
            return False

    def allow_request(self, origin: str) -> None:
        with self._lock:
            st = self._states[origin]
            if st == BreakerState.CLOSED:
                return
            if st == BreakerState.OPEN:
                elapsed = self._clock() - self._opened_at.get(origin, 0.0)
                if elapsed < self.cooldown_secs:
                    raise BreakerOpenError(f"Circuit breaker Open for {origin}")
                self._states[origin] = BreakerState.HALF_OPEN
                self._probe_in_flight[origin] = True
                self._emit(origin, BreakerState.OPEN, BreakerState.HALF_OPEN, "cooldown_elapsed")
                return
            if st == BreakerState.HALF_OPEN:
                if self._probe_in_flight[origin]:
                    raise BreakerOpenError(f"Circuit breaker Half-Open probe in flight for {origin}")
                self._probe_in_flight[origin] = True

    def record_success(self, origin: str) -> None:
        with self._lock:
            prev = self._states[origin]
            self._failures[origin] = 0
            self._probe_in_flight[origin] = False
            if prev != BreakerState.CLOSED:
                self._states[origin] = BreakerState.CLOSED
                self._emit(origin, prev, BreakerState.CLOSED, "probe_succeeded")

    def record_failure(self, origin: str) -> None:
        with self._lock:
            prev = self._states[origin]
            self._probe_in_flight[origin] = False
            if prev == BreakerState.HALF_OPEN:
                self._states[origin] = BreakerState.OPEN
                self._opened_at[origin] = self._clock()
                self._emit(origin, BreakerState.HALF_OPEN, BreakerState.OPEN, "probe_failed")
                return
            self._failures[origin] += 1
            if self._failures[origin] >= self.failure_threshold:
                self._states[origin] = BreakerState.OPEN
                self._opened_at[origin] = self._clock()
                self._emit(
                    origin,
                    prev,
                    BreakerState.OPEN,
                    f"consecutive_failures={self._failures[origin]}",
                )

    def force_reset(self, origin: str) -> None:
        with self._lock:
            prev = self._states[origin]
            self._states[origin] = BreakerState.CLOSED
            self._failures[origin] = 0
            self._probe_in_flight[origin] = False
            if prev != BreakerState.CLOSED:
                self._emit(origin, prev, BreakerState.CLOSED, "manual_reset")


class TelemetryIsolation:
    """Isolates background telemetry from interactive agent RPCs."""

    def __init__(self, breaker: CircuitBreaker, *, hard_disable: bool = False) -> None:
        self._breaker = breaker
        self.hard_disable = hard_disable
        self.dropped_count = 0
        self.sent_count = 0

    def try_emit_background(self, send_fn: Callable[[], None]) -> bool:
        if self.hard_disable or self._breaker.any_open():
            self.dropped_count += 1
            return False
        send_fn()
        self.sent_count += 1
        return True


class ConcurrencySemaphore:
    """Queues concurrent agents so 24 agents queue cleanly without stampeding."""

    def __init__(self, max_concurrent: int = 8) -> None:
        self.max_concurrent = max_concurrent
        self._sem = threading.BoundedSemaphore(max_concurrent)
        self._lock = threading.Lock()
        self.in_flight = 0
        self.peak_in_flight = 0
        self.total_queued = 0

    @contextmanager
    def slot(self, timeout_secs: float = 30.0) -> Iterator[None]:
        with self._lock:
            self.total_queued += 1
        acquired = self._sem.acquire(timeout=timeout_secs)
        if not acquired:
            raise TimeoutError(f"ConcurrencySemaphore timed out after {timeout_secs}s")
        with self._lock:
            self.in_flight += 1
            if self.in_flight > self.peak_in_flight:
                self.peak_in_flight = self.in_flight
        try:
            yield
        finally:
            with self._lock:
                self.in_flight = max(0, self.in_flight - 1)
            self._sem.release()


class RequeueTracker:
    """Enforces the 3-requeue rule: fail fast after 3 failed attempts."""

    def __init__(self, max_attempts: int = 3) -> None:
        self.max_attempts = max_attempts
        self._attempts: Dict[str, int] = collections.defaultdict(int)

    def attempt(self, job_id: str) -> int:
        if self._attempts[job_id] >= self.max_attempts:
            raise RequeueLimitError(
                f"Job {job_id} exceeded max attempts ({self.max_attempts})"
            )
        self._attempts[job_id] += 1
        return self._attempts[job_id]

    def attempts_for(self, job_id: str) -> int:
        return self._attempts[job_id]


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes
    headers: Dict[str, str]


class ResilientNetworkClient:
    """Loopback HTTP client enforcing FD cap, timeouts, retry budget, and circuit breaker."""

    def __init__(
        self,
        *,
        pool: Optional[ConnectionPool] = None,
        retry_budget: Optional[RetryBudget] = None,
        breaker: Optional[CircuitBreaker] = None,
        timeout_secs: float = 10.0,
        max_attempts: int = 3,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.pool = pool or ConnectionPool(max_per_origin=8, max_global=24)
        self.retry_budget = retry_budget or RetryBudget()
        self.breaker = breaker or CircuitBreaker()
        self.timeout_secs = timeout_secs
        self.max_attempts = max_attempts
        self._sleep = sleep_fn

    def request(
        self,
        method: str,
        url: str,
        *,
        body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        idempotent: bool = True,
    ) -> HttpResponse:
        parsed = urllib.parse.urlparse(url)
        if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise PermissionError(
                f"Non-loopback destination blocked by harness egress boundary: {parsed.hostname}"
            )
        origin = f"{parsed.scheme}://{parsed.netloc}"
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        last_exc: Optional[Exception] = None
        attempts = self.max_attempts if idempotent else 1

        for attempt_idx in range(attempts):
            self.breaker.allow_request(origin)
            conn: Optional[http.client.HTTPConnection] = None
            try:
                with self.pool.acquire(origin):
                    conn = http.client.HTTPConnection(
                        parsed.hostname,
                        parsed.port or 80,
                        timeout=self.timeout_secs,
                    )
                    conn.request(method, path, body=body, headers=headers or {})
                    resp = conn.getresponse()
                    data = resp.read()
                    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                    conn.close()
                    conn = None
                    if resp.status >= 500:
                        self.breaker.record_failure(origin)
                        raise ConnectionError(f"Upstream 5xx status {resp.status}")
                    self.breaker.record_success(origin)
                    self.retry_budget.reset_backoff(origin)
                    return HttpResponse(status=resp.status, body=data, headers=resp_headers)
            except (OSError, http.client.HTTPException, ConnectionError) as exc:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                self.breaker.record_failure(origin)
                last_exc = exc
                if attempt_idx + 1 >= attempts:
                    raise
                delay = self.retry_budget.record_retry(origin)
                self._sleep(delay)

        assert last_exc is not None
        raise last_exc
