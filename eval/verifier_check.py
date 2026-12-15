"""4-point verifier validator for benchmark and GRPO tasks.

Checks before any task enters acceptance or RL:
1. Reference solution earns max reward (1.0).
2. No-op (initial files unchanged) fails (reward < 1.0, behaviour fails).
3. Known-wrong solution does not beat no-op and fails.
4. Replaying the reference solution yields the exact same reward (deterministic).
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

from harness.sensors import SensorPipeline
from sandbox.runner import SandboxConfig, SandboxRunner


@dataclass(frozen=True)
class VerifierAudit:
    task_id: str
    valid: bool
    reference_reward: float
    noop_reward: float
    wrong_reward: float
    replay_reward: float
    reason: str


def _run_variant(task: Dict[str, Any], override_content: str | None) -> float:
    with tempfile.TemporaryDirectory(prefix="verify-") as tmp:
        root = Path(tmp)
        ws = root / "workspace"
        scratch = root / "scratch"
        ws.mkdir()
        scratch.mkdir()
        for rel, content in task["initial_files"].items():
            (ws / rel).write_text(content, encoding="utf-8")
        if override_content is not None:
            (ws / task["target_file"]).write_text(override_content, encoding="utf-8")
        sandbox = SandboxRunner(
            SandboxConfig(workspace=ws, scratch_dir=scratch, command_timeout_secs=15.0)
        )
        pipeline = SensorPipeline(behaviour_cmd=task["behaviour_cmd"])
        report = pipeline.run(sandbox)
        return report.grpo_reward


def validate_task_verifier(task: Dict[str, Any]) -> VerifierAudit:
    tid = str(task["id"])
    ref_r = _run_variant(task, task["reference_solution"])
    noop_r = _run_variant(task, None)
    wrong_r = _run_variant(task, task["wrong_solution"])
    replay_r = _run_variant(task, task["reference_solution"])

    if ref_r < 1.0:
        return VerifierAudit(tid, False, ref_r, noop_r, wrong_r, replay_r, f"reference reward {ref_r} < 1.0")
    if noop_r >= ref_r:
        return VerifierAudit(tid, False, ref_r, noop_r, wrong_r, replay_r, f"noop reward {noop_r} >= ref")
    if wrong_r > noop_r or wrong_r >= 1.0:
        return VerifierAudit(tid, False, ref_r, noop_r, wrong_r, replay_r, f"wrong reward {wrong_r} beat noop")
    if replay_r != ref_r:
        return VerifierAudit(tid, False, ref_r, noop_r, wrong_r, replay_r, "reference replay not deterministic")
    return VerifierAudit(tid, True, ref_r, noop_r, wrong_r, replay_r, "ok")


def validate_task_suite(suite: Dict[str, Any]) -> List[VerifierAudit]:
    return [validate_task_verifier(t) for t in suite["tasks"]]
