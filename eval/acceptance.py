"""One-command acceptance runner: baseline (Claude) vs Inkling 2 Mini + adapter inside LianYaoHu.

Reports score, cost (tokens + USD), latency (p50/p95), categorized failure list,
and writes public redacted JSONL trajectories.
"""

from __future__ import annotations

import argparse
import collections
import json
import statistics
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from agent.provider import (
    CLAUDE_BASELINE_PRICING,
    INKLING_PRICING,
    DeterministicScriptedAgent,
)
from harness.contracts import (
    AgentTurnRequest,
    AgentTurnResponse,
    RunReport,
    TokenUsage,
    ToolCall,
)
from harness.engine import InklingHarness
from harness.sensors import SensorPipeline
from sandbox.runner import SandboxConfig, SandboxRunner

from .verifier_check import validate_task_suite


DEFAULT_SUITE_PATH = Path(__file__).with_name("tasks") / "heldout_v1.json"


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


def summarize_agent_runs(agent_label: str, reports: List[RunReport]) -> Dict[str, Any]:
    total = len(reports)
    passed = sum(1 for r in reports if r.passed)
    failed = [r for r in reports if not r.passed]
    failure_counts: Dict[str, int] = collections.Counter(r.failure_category.value for r in failed)
    latencies = [r.wall_time_ms for r in reports]
    return {
        "agent": agent_label,
        "tasks_total": total,
        "tasks_passed": passed,
        "tasks_failed": len(failed),
        "pass_rate": round((passed / total) if total else 0.0, 4),
        "mean_grpo_reward": round(
            statistics.mean(r.grpo_reward for r in reports) if reports else 0.0, 4
        ),
        "tokens": {
            "input": sum(r.input_tokens for r in reports),
            "cached_input": sum(r.cached_input_tokens for r in reports),
            "output": sum(r.output_tokens for r in reports),
        },
        "cost_usd": round(sum(r.cost_usd for r in reports), 6),
        "latency_ms": {
            "total": round(sum(latencies), 2),
            "p50": _percentile(latencies, 50.0),
            "p95": _percentile(latencies, 95.0),
        },
        "failure_counts": dict(failure_counts),
        "failures": [
            {
                "task_id": r.task_id,
                "category": r.failure_category.value,
                "error": r.error_summary,
                "trajectory_path": r.trajectory_path,
            }
            for r in failed
        ],
        "per_task": [r.to_dict() for r in reports],
    }


def make_demo_agent(
    *,
    label: str,
    model_id: str,
    adapter_id: str,
    pricing: Any,
    task_map: Dict[str, Dict[str, Any]],
    fail_task_ids: Optional[set[str]] = None,
    style_issue_task_ids: Optional[set[str]] = None,
) -> DeterministicScriptedAgent:
    fail_ids = fail_task_ids or set()
    style_ids = style_issue_task_ids or set()

    def _turn(req: AgentTurnRequest) -> AgentTurnResponse:
        task = task_map[req.task_id]
        if req.task_id in fail_ids:
            code = task["wrong_solution"]
        elif req.task_id in style_ids:
            # Passes compile & behaviour, fails style (trailing whitespace)
            code = task["reference_solution"].rstrip("\n") + "   \n"
        else:
            code = task["reference_solution"]

        in_tok = 900
        cached_tok = 300
        out_tok = 220
        return AgentTurnResponse(
            assistant_text=f"Applying solution for {req.task_id}.",
            tool_calls=[
                ToolCall(
                    call_id=f"tc-{req.task_id}-{req.turn_index}",
                    name="write_file",
                    arguments={"path": task["target_file"], "content": code},
                )
            ],
            done=True,
            usage=TokenUsage(
                input_tokens=in_tok,
                cached_input_tokens=cached_tok,
                output_tokens=out_tok,
                cost_usd=pricing.compute_usd(in_tok, cached_tok, out_tok),
            ),
            latency_ms=12.0,
            model_id=model_id,
            adapter_id=adapter_id,
        )

    return DeterministicScriptedAgent(
        label=label,
        model_id=model_id,
        adapter_id=adapter_id,
        pricing=pricing,
        turn_fn=_turn,
    )


def run_acceptance(
    *,
    suite_path: Path = DEFAULT_SUITE_PATH,
    artifacts_dir: Path,
    bundle_version: str = "0.1.0",
    baseline_factory: Optional[Callable[[Dict[str, Dict[str, Any]]], Any]] = None,
    target_factory: Optional[Callable[[Dict[str, Dict[str, Any]]], Any]] = None,
) -> Dict[str, Any]:
    suite = json.loads(suite_path.read_text(encoding="utf-8"))
    audits = validate_task_suite(suite)
    invalid = [a for a in audits if not a.valid]
    if invalid:
        raise ValueError(f"Task verifier validation failed: {[a.task_id for a in invalid]}")

    tasks = suite["tasks"]
    task_map = {t["id"]: t for t in tasks}

    baseline_agent = (
        baseline_factory(task_map)
        if baseline_factory
        else make_demo_agent(
            label="claude-baseline",
            model_id="claude-sonnet-4-5",
            adapter_id="none",
            pricing=CLAUDE_BASELINE_PRICING,
            task_map=task_map,
        )
    )
    target_agent = (
        target_factory(task_map)
        if target_factory
        else make_demo_agent(
            label="inkling-2-mini",
            model_id="thinkingmachines/Inkling-2-Mini",
            adapter_id="pi-adapter-v1",
            pricing=INKLING_PRICING,
            task_map=task_map,
        )
    )

    baseline_reports: List[RunReport] = []
    target_reports: List[RunReport] = []

    # Alternating order per task to avoid time/proxy drift
    for idx, task in enumerate(tasks):
        order = (
            [("baseline", baseline_agent), ("target", target_agent)]
            if idx % 2 == 0
            else [("target", target_agent), ("baseline", baseline_agent)]
        )
        for role, agent in order:
            with tempfile.TemporaryDirectory(prefix=f"acc-{task['id']}-{role}-") as tmp:
                root = Path(tmp)
                ws = root / "workspace"
                scratch = root / "scratch"
                ws.mkdir()
                scratch.mkdir()
                for rel, content in task["initial_files"].items():
                    (ws / rel).write_text(content, encoding="utf-8")

                sandbox = SandboxRunner(
                    SandboxConfig(workspace=ws, scratch_dir=scratch, command_timeout_secs=30.0)
                )
                pipeline = SensorPipeline(behaviour_cmd=task["behaviour_cmd"])
                harness = InklingHarness(
                    sandbox=sandbox,
                    agent=agent,
                    sensors=pipeline,
                    bundle_version=bundle_version,
                    artifacts_dir=artifacts_dir,
                )
                rep = harness.run_task(
                    task_id=task["id"],
                    prompt=task["prompt"],
                    run_id=f"{bundle_version}-{role}-{task['id']}",
                )
                if role == "baseline":
                    baseline_reports.append(rep)
                else:
                    target_reports.append(rep)

    base_summary = summarize_agent_runs(baseline_agent.label, baseline_reports)
    target_summary = summarize_agent_runs(target_agent.label, target_reports)

    report = {
        "task_set_version": suite["task_set_version"],
        "bundle_version": bundle_version,
        "verifiers_validated": len(audits),
        "baseline": base_summary,
        "target": target_summary,
        "delta": {
            "pass_rate_delta": round(target_summary["pass_rate"] - base_summary["pass_rate"], 4),
            "cost_usd_delta": round(target_summary["cost_usd"] - base_summary["cost_usd"], 6),
            "p50_latency_ms_delta": round(
                target_summary["latency_ms"]["p50"] - base_summary["latency_ms"]["p50"], 2
            ),
            "failures_delta": target_summary["tasks_failed"] - base_summary["tasks_failed"],
        },
    }
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    (artifacts_dir / "acceptance-report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run sandboxed acceptance suite.")
    parser.add_argument("--suite", type=Path, default=DEFAULT_SUITE_PATH)
    parser.add_argument("--artifacts", type=Path, default=Path("artifacts/acceptance"))
    parser.add_argument("--bundle-version", default="0.1.0")
    args = parser.parse_args()
    report = run_acceptance(
        suite_path=args.suite,
        artifacts_dir=args.artifacts,
        bundle_version=args.bundle_version,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
