"""End-to-end tests for one-command acceptance and full offline human-gated RSI loop."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agent.provider import INKLING_PRICING
from eval.acceptance import make_demo_agent, run_acceptance
from harness.versioning import BundleManager, BundleManifest
from rsi.loop import RsiCandidate, RsiLoop


class TestAcceptanceAndRsiE2E(unittest.TestCase):
    def test_one_command_acceptance_reports_score_cost_latency_failures_and_trajectories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            art = Path(tmp) / "artifacts"
            report = run_acceptance(
                artifacts_dir=art,
                bundle_version="0.1.0",
                target_factory=lambda tmap: make_demo_agent(
                    label="inkling-2-mini",
                    model_id="thinkingmachines/Inkling-2-Mini",
                    adapter_id="pi-adapter-v1",
                    pricing=INKLING_PRICING,
                    task_map=tmap,
                    fail_task_ids={"t04_parse_kv"},
                ),
            )
            self.assertEqual(report["baseline"]["tasks_total"], 10)
            self.assertEqual(report["baseline"]["tasks_passed"], 10)
            self.assertEqual(report["target"]["tasks_passed"], 9)
            self.assertEqual(report["target"]["tasks_failed"], 1)
            self.assertEqual(report["target"]["failure_counts"], {"behaviour": 1})
            self.assertLess(report["target"]["cost_usd"], report["baseline"]["cost_usd"])
            self.assertIn("p50", report["target"]["latency_ms"])
            self.assertIn("p95", report["target"]["latency_ms"])
            self.assertTrue((art / "acceptance-report.json").exists())

            for row in report["target"]["per_task"]:
                self.assertTrue(Path(row["trajectory_path"]).exists())

    def test_full_offline_rsi_cycle_with_human_approval_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mgr = BundleManager(root / "bundles")
            m1 = BundleManifest("0.1.0", "sb1", "0.1.0", "inkling-2-mini", "pi-v1", "p1", "heldout-v1.0.0", 1.0, "init")
            mgr.register(m1)
            mgr.promote("0.1.0")

            # Run v0.1.0 with one style failure (GRPO reward 0.85 -> failed task)
            art1 = root / "art-v1"
            eval_v1 = run_acceptance(
                artifacts_dir=art1,
                bundle_version="0.1.0",
                target_factory=lambda tmap: make_demo_agent(
                    label="inkling-2-mini",
                    model_id="thinkingmachines/Inkling-2-Mini",
                    adapter_id="pi-v1",
                    pricing=INKLING_PRICING,
                    task_map=tmap,
                    style_issue_task_ids={"t02_normalize_slug"},
                ),
            )
            # Run candidate v0.2.0 fixing that style issue (one atomic adapter change)
            art2 = root / "art-v2"
            eval_v2 = run_acceptance(
                artifacts_dir=art2,
                bundle_version="0.2.0",
                target_factory=lambda tmap: make_demo_agent(
                    label="inkling-2-mini",
                    model_id="thinkingmachines/Inkling-2-Mini",
                    adapter_id="pi-v2",
                    pricing=INKLING_PRICING,
                    task_map=tmap,
                ),
            )

            rsi = RsiLoop(mgr, root / "rsi-records")

            # Enforce 1-change rule
            with self.assertRaises(ValueError):
                rsi.evaluate_candidate(
                    candidate=RsiCandidate("bad", "adapter", "bundled two changes", "0.2.0", changes_count=2),
                    failure_logs=[],
                    baseline_eval=eval_v1["target"],
                    candidate_eval=eval_v2["target"],
                )

            failure_logs = [Path(f["trajectory_path"]) for f in eval_v1["target"]["failures"]]
            rec = rsi.evaluate_candidate(
                candidate=RsiCandidate(
                    candidate_id="rsi-001",
                    change_type="adapter",
                    description="Fix trailing whitespace in pi-v2 adapter via GRPO style sensor reward",
                    target_version="0.2.0",
                    changes_count=1,
                ),
                failure_logs=failure_logs,
                baseline_eval=eval_v1["target"],
                candidate_eval=eval_v2["target"],
            )
            self.assertEqual(rec.status, "pending_human_approval")
            self.assertEqual(rec.failure_bucket_counts, {"style": 1})
            self.assertEqual(rec.regressions, [])
            self.assertTrue(rec.eligible_for_promotion)
            # Active bundle MUST NOT have changed before human approval
            self.assertEqual(mgr.active().version, "0.1.0")

            # Human approves and promotes v0.2.0
            m2 = BundleManifest("0.2.0", "sb1", "0.1.0", "inkling-2-mini", "pi-v2", "p1", "heldout-v1.0.0", 2.0, "rsi-001")
            approved = rsi.record_human_decision(
                candidate_id="rsi-001",
                approved=True,
                reviewer="Aileen",
                note="Measured pass rate 0.75 -> 1.00, zero regressions.",
                new_manifest=m2,
            )
            self.assertEqual(approved.status, "approved_promoted")
            self.assertEqual(mgr.active().version, "0.2.0")

            # One-command rollback restores v0.1.0 cleanly
            rolled = mgr.rollback()
            self.assertEqual(rolled.version, "0.1.0")
            self.assertTrue((root / "rsi-records" / "rsi-001.json").exists())


if __name__ == "__main__":
    unittest.main()
