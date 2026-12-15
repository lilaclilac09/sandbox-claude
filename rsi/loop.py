"""Offline, human-gated RSI loop:
failure logs -> classify -> one change -> re-run -> human approval.

Hard invariant: the public/production system NEVER self-modifies live.
"""

from __future__ import annotations

import collections
import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from harness.versioning import BundleManager, BundleManifest


@dataclass(frozen=True)
class ClassifiedFailure:
    run_id: str
    task_id: str
    category: str
    grpo_reward: float
    error_summary: str


@dataclass(frozen=True)
class RsiCandidate:
    candidate_id: str
    change_type: str  # "adapter" | "prompt" | "harness"
    description: str
    target_version: str
    changes_count: int = 1

    def validate(self) -> None:
        if self.change_type not in ("adapter", "prompt", "harness"):
            raise ValueError(f"Unsupported RSI change_type: {self.change_type}")
        if self.changes_count != 1:
            raise ValueError("RSI rule violation: exactly ONE atomic change per cycle is allowed")


@dataclass
class RsiCycleRecord:
    candidate: Dict[str, Any]
    classified_failures: List[Dict[str, Any]]
    failure_bucket_counts: Dict[str, int]
    baseline_pass_rate: float
    candidate_pass_rate: float
    baseline_mean_grpo: float
    candidate_mean_grpo: float
    regressions: List[str]
    eligible_for_promotion: bool
    status: str  # "pending_human_approval" | "approved_promoted" | "rejected_archived"
    human_reviewer: Optional[str] = None
    human_note: Optional[str] = None
    decided_at: Optional[float] = None


class RsiLoop:
    """Offline RSI orchestrator; never mutates live bundle without explicit human approval."""

    def __init__(self, bundle_manager: BundleManager, records_dir: Path) -> None:
        self.bundle_manager = bundle_manager
        self.records_dir = records_dir
        self.records_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def ingest_and_classify(trajectory_paths: List[Path]) -> List[ClassifiedFailure]:
        failures: List[ClassifiedFailure] = []
        for path in trajectory_paths:
            if not path.exists():
                continue
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    ev = json.loads(line)
                    if ev.get("event_type") == "run_complete":
                        p = ev["payload"]
                        if not p.get("passed", False):
                            failures.append(
                                ClassifiedFailure(
                                    run_id=str(p["run_id"]),
                                    task_id=str(p["task_id"]),
                                    category=str(p.get("failure_category", "wrong_answer")),
                                    grpo_reward=float(p.get("grpo_reward", 0.0)),
                                    error_summary=str(p.get("error_summary") or ""),
                                )
                            )
        return failures

    def evaluate_candidate(
        self,
        *,
        candidate: RsiCandidate,
        failure_logs: List[Path],
        baseline_eval: Dict[str, Any],
        candidate_eval: Dict[str, Any],
    ) -> RsiCycleRecord:
        """Stage 1-4: ingest -> classify -> validate 1 change -> compare held-out paired runs."""
        candidate.validate()
        # Verify production runtime remains read-only before/during offline evaluation
        self.bundle_manager.assert_read_only_runtime()

        classified = self.ingest_and_classify(failure_logs)
        buckets = dict(collections.Counter(f.category for f in classified))

        base_by_task = {t["task_id"]: t for t in baseline_eval["per_task"]}
        cand_by_task = {t["task_id"]: t for t in candidate_eval["per_task"]}

        regressions: List[str] = []
        for tid, btask in base_by_task.items():
            if btask["passed"] and not cand_by_task.get(tid, {}).get("passed", False):
                regressions.append(tid)

        improved = (
            candidate_eval["pass_rate"] > baseline_eval["pass_rate"]
            or candidate_eval["mean_grpo_reward"] > baseline_eval["mean_grpo_reward"]
            or candidate_eval["cost_usd"] < baseline_eval["cost_usd"]
        )
        eligible = (len(regressions) == 0) and improved

        record = RsiCycleRecord(
            candidate=asdict(candidate),
            classified_failures=[asdict(f) for f in classified],
            failure_bucket_counts=buckets,
            baseline_pass_rate=float(baseline_eval["pass_rate"]),
            candidate_pass_rate=float(candidate_eval["pass_rate"]),
            baseline_mean_grpo=float(baseline_eval["mean_grpo_reward"]),
            candidate_mean_grpo=float(candidate_eval["mean_grpo_reward"]),
            regressions=regressions,
            eligible_for_promotion=eligible,
            status="pending_human_approval",
        )
        self._save(candidate.candidate_id, record)
        return record

    def record_human_decision(
        self,
        *,
        candidate_id: str,
        approved: bool,
        reviewer: str,
        note: str,
        new_manifest: Optional[BundleManifest] = None,
    ) -> RsiCycleRecord:
        """Stage 5: explicit human approval promotes new bundle; rejection archives evidence."""
        record = self.load(candidate_id)
        if approved:
            if not record.eligible_for_promotion:
                raise ValueError(
                    f"Cannot approve candidate {candidate_id}: regressions={record.regressions}"
                )
            if new_manifest is None:
                raise ValueError("new_manifest is required when approving an RSI promotion")
            self.bundle_manager.register(new_manifest)
            self.bundle_manager.promote(new_manifest.version)
            record.status = "approved_promoted"
        else:
            record.status = "rejected_archived"

        record.human_reviewer = reviewer
        record.human_note = note
        record.decided_at = time.time()
        self._save(candidate_id, record)
        return record

    def _record_path(self, candidate_id: str) -> Path:
        return self.records_dir / f"{candidate_id}.json"

    def _save(self, candidate_id: str, record: RsiCycleRecord) -> None:
        self._record_path(candidate_id).write_text(
            json.dumps(asdict(record), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def load(self, candidate_id: str) -> RsiCycleRecord:
        data = json.loads(self._record_path(candidate_id).read_text(encoding="utf-8"))
        return RsiCycleRecord(**data)
