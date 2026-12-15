"""Run real Tinker Inkling rollouts inside the sandbox through KeyShieldProxy.

Zero raw credentials enter the sandbox environment or trajectory logs:
- TINKER_API_KEY is loaded into KeyShieldVault on the host side only.
- KeyShieldProxy strips dummy sandbox auth headers and injects x-api-key only
  for the allowlisted Tinker origin.
- Every JSONL trajectory is verified to contain zero occurrences of the key.
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from agent.provider import AdapterConfig, INKLING_PRICING, LoopbackMessagesProvider, Pricing
from eval.acceptance import summarize_agent_runs
from eval.verifier_check import validate_task_suite
from harness.engine import BudgetConfig, InklingHarness
from harness.logging_jsonl import Redactor
from harness.resilience import ResilientNetworkClient
from harness.sensors import SensorPipeline
from sandbox.keyshield_proxy import KeyShieldProxy, KeyShieldVault
from sandbox.runner import SandboxConfig, SandboxRunner

TINKER_UPSTREAM_ORIGIN = "https://tinker.thinkingmachines.dev/services/tinker-prod/anthropic/api"
INKLING_SMALL_PRICING = Pricing(input_per_million=0.60, cached_input_per_million=0.06, output_per_million=2.00)

SYSTEM_PROMPT = (
    "You are a concise, disciplined coding agent running inside a Seatbelt sandbox. "
    "You have tools: read_file, write_file, list_files, run_command. "
    "Read test_solution.py and solution.py, write the complete working solution.py using write_file, "
    "and run the unit tests with run_command (command: ['python3', '-m', 'unittest', 'test_solution.py']) to verify. "
    "Once tests pass, stop calling tools and give a one-sentence confirmation."
)


def run_live_tinker_suite(
    *,
    task_file: Path,
    artifacts_dir: Path,
    models: List[str],
    bundle_version: str = "v1.1.0-live-tinker",
    max_tasks: int = 10,
) -> Dict[str, Any]:
    api_key = os.environ.get("TINKER_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("TINKER_API_KEY must be set in host environment")

    suite = json.loads(task_file.read_text(encoding="utf-8"))
    audits = validate_task_suite(suite)
    failed_audits = [a.task_id for a in audits if not a.valid]
    if failed_audits:
        raise RuntimeError(f"Verifier validation failed for tasks: {failed_audits}")

    tasks = list(suite["tasks"])[:max_tasks]
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    redactor = Redactor(extra_literals=[api_key])

    vault = KeyShieldVault()
    vault.set_origin_secret(TINKER_UPSTREAM_ORIGIN, "x-api-key", api_key)
    proxy = KeyShieldProxy(vault, allowlisted_origins=[TINKER_UPSTREAM_ORIGIN])
    proxy.start()

    net_client = ResilientNetworkClient(timeout_secs=90.0)
    runs_by_model: Dict[str, List[Dict[str, Any]]] = {m: [] for m in models}

    try:
        for task in tasks:
            for model_id in models:
                pricing = INKLING_PRICING if "Mini" in model_id else INKLING_SMALL_PRICING
                label = model_id.split("/")[-1].lower()
                with tempfile.TemporaryDirectory(prefix=f"live-{label}-{task['id']}-") as tmp:
                    tmp_path = Path(tmp)
                    ws = tmp_path / "workspace"
                    scratch = tmp_path / "scratch"
                    ws.mkdir()
                    scratch.mkdir()
                    for rel, content in task["initial_files"].items():
                        (ws / rel).write_text(content, encoding="utf-8")

                    sandbox = SandboxRunner(
                        SandboxConfig(
                            workspace=ws,
                            scratch_dir=scratch,
                            proxy_url=proxy.base_url,
                        )
                    )
                    sensors = SensorPipeline(behaviour_cmd=list(task["behaviour_cmd"]))
                    provider = LoopbackMessagesProvider(
                        label=label,
                        proxy_base_url=proxy.base_url,
                        upstream_origin=TINKER_UPSTREAM_ORIGIN,
                        config=AdapterConfig(
                            model_id=model_id,
                            adapter_id="tinker-anthropic-v1",
                            system_prompt=SYSTEM_PROMPT,
                            pricing=pricing,
                        ),
                        network_client=net_client,
                    )
                    harness = InklingHarness(
                        sandbox=sandbox,
                        agent=provider,
                        sensors=sensors,
                        bundle_version=bundle_version,
                        artifacts_dir=artifacts_dir / "trajectories",
                        budget=BudgetConfig(max_turns=6, max_tokens=48_000, max_cost_usd=0.25),
                        redactor=redactor,
                    )
                    report = harness.run_task(
                        task_id=task["id"],
                        prompt=task["prompt"],
                        run_id=f"{label}-{task['id']}",
                    )
                    rec = report.to_dict()
                    runs_by_model[model_id].append(rec)
                    print(
                        f"[{label}] {task['id']}: passed={report.passed} "
                        f"reward={report.grpo_reward:.2f} turns={report.turns} "
                        f"tokens={report.input_tokens}+{report.output_tokens} "
                        f"cost=${report.cost_usd:.6f} "
                        f"wall={report.wall_time_ms:.0f}ms "
                        f"fail={report.failure_category.value}",
                        flush=True,
                    )
    finally:
        proxy.stop()

    # Verify zero secret leakage across all written trajectories
    leaked = []
    for p in (artifacts_dir / "trajectories").rglob("*.jsonl"):
        if api_key in p.read_text(encoding="utf-8"):
            leaked.append(str(p))
    if leaked:
        raise RuntimeError(f"Secret leakage detected in trajectories: {leaked}")

    summaries = {}
    for model_id in models:
        recs = runs_by_model[model_id]
        total = len(recs)
        passed = sum(1 for r in recs if r["passed"])
        fail_counts: Dict[str, int] = {}
        for r in recs:
            fc = r["failure_category"]
            if fc != "none":
                fail_counts[fc] = fail_counts.get(fc, 0) + 1
        latencies = sorted(r["wall_time_ms"] for r in recs)
        p50 = latencies[len(latencies) // 2] if latencies else 0.0
        p95 = latencies[min(len(latencies) - 1, int(round(0.95 * (len(latencies) - 1))))] if latencies else 0.0
        summaries[model_id] = {
            "total_tasks": total,
            "passed_tasks": passed,
            "pass_rate": round(passed / total, 4) if total else 0.0,
            "mean_grpo_reward": round(sum(r["grpo_reward"] for r in recs) / total, 4) if total else 0.0,
            "total_input_tokens": sum(r["tokens"]["input"] for r in recs),
            "total_output_tokens": sum(r["tokens"]["output"] for r in recs),
            "total_cost_usd": round(sum(r["cost_usd"] for r in recs), 6),
            "p50_wall_time_ms": round(p50, 2),
            "p95_wall_time_ms": round(p95, 2),
            "failure_counts": fail_counts,
        }

    output = {
        "task_set_version": suite["task_set_version"],
        "bundle_version": bundle_version,
        "upstream_origin": TINKER_UPSTREAM_ORIGIN,
        "secret_leak_check": "PASS (0 occurrences of TINKER_API_KEY in trajectories)",
        "summaries": summaries,
        "runs": runs_by_model,
    }
    report_path = artifacts_dir / "live-tinker-report.json"
    report_path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description="Run live Tinker Inkling rollouts inside sandbox-claude")
    parser.add_argument("--tasks", default="eval/tasks/heldout_v1.json")
    parser.add_argument("--artifacts", default="artifacts/live_tinker")
    parser.add_argument(
        "--models",
        nargs="+",
        default=["thinkingmachines/Inkling-2-Mini"],
    )
    parser.add_argument("--max-tasks", type=int, default=10)
    args = parser.parse_args()

    result = run_live_tinker_suite(
        task_file=Path(args.tasks),
        artifacts_dir=Path(args.artifacts),
        models=args.models,
        max_tasks=args.max_tasks,
    )
    print(json.dumps(result["summaries"], indent=2))


if __name__ == "__main__":
    main()
