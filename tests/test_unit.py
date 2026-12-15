"""Unit tests for sensors, GRPO rewards, resilience controls, redaction, versioning, and verifiers."""

from __future__ import annotations

import json
import random
import tempfile
import unittest
from pathlib import Path

from eval.acceptance import DEFAULT_SUITE_PATH
from eval.verifier_check import validate_task_suite
from harness.logging_jsonl import JsonlEventLogger, Redactor
from harness.resilience import (
    BreakerOpenError,
    BreakerState,
    CircuitBreaker,
    ConnectionPool,
    FdCapExceededError,
    RequeueLimitError,
    RequeueTracker,
    RetryBudget,
    RetryBudgetExhaustedError,
    TelemetryIsolation,
)
from harness.sensors import SensorPipeline, compute_grpo_reward
from harness.versioning import BundleManager, BundleManifest
from sandbox.runner import SandboxConfig, SandboxRunner


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, secs: float) -> None:
        self.now += secs


class TestSensorsAndGrpo(unittest.TestCase):
    def test_sensor_order_short_circuits_on_compile_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, scratch = Path(tmp) / "ws", Path(tmp) / "sc"
            ws.mkdir()
            (ws / "bad.py").write_text("def broken(:\n", encoding="utf-8")
            sb = SandboxRunner(SandboxConfig(workspace=ws, scratch_dir=scratch))
            rep = SensorPipeline(behaviour_cmd=["python3", "-c", "print('ok')"]).run(sb)
            self.assertEqual(rep.execution_order, ["compile"])
            self.assertFalse(rep.compile.passed)
            self.assertTrue(rep.behaviour.skipped)
            self.assertTrue(rep.style.skipped)
            self.assertEqual(rep.grpo_reward, 0.0)

    def test_sensor_order_short_circuits_on_behaviour_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, scratch = Path(tmp) / "ws", Path(tmp) / "sc"
            ws.mkdir()
            (ws / "good.py").write_text("x = 1\n", encoding="utf-8")
            sb = SandboxRunner(SandboxConfig(workspace=ws, scratch_dir=scratch))
            rep = SensorPipeline(behaviour_cmd=["python3", "-c", "raise SystemExit(1)"]).run(sb)
            self.assertEqual(rep.execution_order, ["compile", "behaviour"])
            self.assertTrue(rep.compile.passed)
            self.assertFalse(rep.behaviour.passed)
            self.assertTrue(rep.style.skipped)
            self.assertEqual(rep.grpo_reward, 0.0)

    def test_sensor_order_all_three_and_grpo_weights(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, scratch = Path(tmp) / "ws", Path(tmp) / "sc"
            ws.mkdir()
            # Trailing whitespace fails style only
            (ws / "ok.py").write_text("x = 1   \n", encoding="utf-8")
            sb = SandboxRunner(SandboxConfig(workspace=ws, scratch_dir=scratch))
            rep = SensorPipeline(behaviour_cmd=["python3", "-c", "print('pass')"]).run(sb)
            self.assertEqual(rep.execution_order, ["compile", "behaviour", "style"])
            self.assertTrue(rep.compile.passed)
            self.assertTrue(rep.behaviour.passed)
            self.assertFalse(rep.style.passed)
            self.assertEqual(rep.grpo_reward, 0.85)

            (ws / "ok.py").write_text("x = 1\n", encoding="utf-8")
            rep2 = SensorPipeline(behaviour_cmd=["python3", "-c", "print('pass')"]).run(sb)
            self.assertTrue(rep2.all_passed)
            self.assertEqual(rep2.grpo_reward, 1.0)

    def test_compute_grpo_reward_contract(self) -> None:
        self.assertEqual(compute_grpo_reward(False, True, True), 0.0)
        self.assertEqual(compute_grpo_reward(True, False, True), 0.0)
        self.assertEqual(compute_grpo_reward(True, True, False), 0.85)
        self.assertEqual(compute_grpo_reward(True, True, True), 1.0)


class TestResiliencePrimitives(unittest.TestCase):
    def test_connection_pool_fd_cap_8(self) -> None:
        pool = ConnectionPool(max_per_origin=8, max_global=16)
        ctxs = [pool.acquire("http://127.0.0.1:9000") for _ in range(8)]
        for c in ctxs:
            c.__enter__()
        try:
            self.assertEqual(pool.active_for("http://127.0.0.1:9000"), 8)
            with self.assertRaises(FdCapExceededError):
                with pool.acquire("http://127.0.0.1:9000"):
                    pass
        finally:
            for c in reversed(ctxs):
                c.__exit__(None, None, None)
        self.assertEqual(pool.active_global(), 0)

    def test_retry_budget_decorrelated_jitter_and_window(self) -> None:
        clock = FakeClock()
        rb = RetryBudget(
            max_retries_per_window=10,
            window_secs=60.0,
            base_delay_secs=0.25,
            cap_delay_secs=30.0,
            clock=clock,
            rng=random.Random(7),
        )
        for _ in range(10):
            delay = rb.record_retry("http://127.0.0.1:9000")
            self.assertGreaterEqual(delay, 0.25)
            self.assertLessEqual(delay, 30.0)
        with self.assertRaises(RetryBudgetExhaustedError):
            rb.record_retry("http://127.0.0.1:9000")
        clock.advance(61.0)
        self.assertEqual(rb.remaining("http://127.0.0.1:9000"), 10)

    def test_circuit_breaker_and_telemetry_isolation(self) -> None:
        clock = FakeClock()
        events = []
        cb = CircuitBreaker(
            failure_threshold=5,
            cooldown_secs=0.618,
            clock=clock,
            event_hook=lambda t, p: events.append((t, p)),
        )
        tel = TelemetryIsolation(cb)
        origin = "http://127.0.0.1:9000"

        self.assertTrue(tel.try_emit_background(lambda: None))
        for _ in range(5):
            cb.record_failure(origin)
        self.assertEqual(cb.state(origin), BreakerState.OPEN)
        self.assertFalse(tel.try_emit_background(lambda: None))
        with self.assertRaises(BreakerOpenError):
            cb.allow_request(origin)

        clock.advance(0.618)
        self.assertEqual(cb.state(origin), BreakerState.HALF_OPEN)
        cb.allow_request(origin)
        # Second concurrent probe rejected while first is in flight
        with self.assertRaises(BreakerOpenError):
            cb.allow_request(origin)
        cb.record_success(origin)
        self.assertEqual(cb.state(origin), BreakerState.CLOSED)
        self.assertTrue(tel.try_emit_background(lambda: None))
        self.assertGreaterEqual(len(events), 3)

    def test_requeue_3_rule(self) -> None:
        rq = RequeueTracker(max_attempts=3)
        self.assertEqual(rq.attempt("job-1"), 1)
        self.assertEqual(rq.attempt("job-1"), 2)
        self.assertEqual(rq.attempt("job-1"), 3)
        with self.assertRaises(RequeueLimitError):
            rq.attempt("job-1")


class TestRedactionVersioningAndVerifiers(unittest.TestCase):
    def test_jsonl_redacts_secrets_and_canaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "trajectory.jsonl"
            canary = "CANARY_SECRET_VALUE_999"
            logger = JsonlEventLogger(
                log_path,
                run_id="r1",
                bundle_version="0.1.0",
                redactor=Redactor(extra_literals=[canary]),
            )
            logger.emit(
                "harness",
                "debug",
                {
                    "a": f"leaked {canary}",
                    "b": "tml-abcdef1234567890",
                    "c": "sk-proj1234567890abcd",
                },
            )
            raw = log_path.read_text(encoding="utf-8")
            self.assertNotIn(canary, raw)
            self.assertNotIn("tml-abcdef1234567890", raw)
            self.assertNotIn("sk-proj1234567890abcd", raw)
            self.assertIn("[REDACTED]", raw)

    def test_bundle_promote_readonly_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = BundleManager(Path(tmp) / "bundles")
            m1 = BundleManifest("0.1.0", "sha1", "0.1.0", "claude", "none", "p1", "v1", 1.0, "init")
            m2 = BundleManifest("0.2.0", "sha1", "0.2.0", "inkling-2-mini", "pi-v1", "p2", "v1", 2.0, "swap")
            mgr.register(m1)
            mgr.promote("0.1.0")
            mgr.assert_read_only_runtime()
            mgr.register(m2)
            mgr.promote("0.2.0")
            self.assertEqual(mgr.active().version, "0.2.0")
            rolled = mgr.rollback()
            self.assertEqual(rolled.version, "0.1.0")
            self.assertEqual(mgr.active().version, "0.1.0")
            mgr.assert_read_only_runtime()

    def test_heldout_task_verifiers_pass_4_point_validation(self) -> None:
        suite = json.loads(DEFAULT_SUITE_PATH.read_text(encoding="utf-8"))
        audits = validate_task_suite(suite)
        self.assertGreaterEqual(len(audits), 4)
        for audit in audits:
            self.assertTrue(audit.valid, f"{audit.task_id}: {audit.reason}")


if __name__ == "__main__":
    unittest.main()
