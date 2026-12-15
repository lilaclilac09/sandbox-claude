"""Inkling harness execution engine with durable checkpoints, budgets, and ordered sensors."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol

from sandbox.runner import SandboxDeniedError, SandboxRunner

from .contracts import (
    AgentTurnRequest,
    AgentTurnResponse,
    FailureCategory,
    RunReport,
    ToolCall,
    ToolResult,
)
from .logging_jsonl import JsonlEventLogger, Redactor
from .resilience import BreakerOpenError, ConcurrencySemaphore
from .sensors import SensorPipeline, SensorSuiteReport


TOOL_SCHEMAS: List[Dict[str, Any]] = [
    {
        "name": "read_file",
        "description": "Read a UTF-8 file inside the sandbox workspace.",
        "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    },
    {
        "name": "write_file",
        "description": "Write a UTF-8 file inside the sandbox workspace.",
        "input_schema": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
    },
    {
        "name": "list_files",
        "description": "List readable files inside the sandbox workspace.",
        "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}},
    },
    {
        "name": "run_command",
        "description": "Execute a command inside the sandbox workspace.",
        "input_schema": {
            "type": "object",
            "properties": {
                "command": {"type": "array", "items": {"type": "string"}},
                "timeout_secs": {"type": "number"},
            },
            "required": ["command"],
        },
    },
]


class AgentProviderProtocol(Protocol):
    label: str

    def next_turn(self, request: AgentTurnRequest) -> AgentTurnResponse:
        ...


@dataclass(frozen=True)
class BudgetConfig:
    max_turns: int = 8
    max_tokens: int = 64_000
    max_cost_usd: float = 0.50
    max_run_wall_secs: float = 1200.0


class InklingHarness:
    """Executes agent tasks strictly inside SandboxRunner with ordered sensors and logging."""

    def __init__(
        self,
        *,
        sandbox: SandboxRunner,
        agent: AgentProviderProtocol,
        sensors: SensorPipeline,
        bundle_version: str,
        artifacts_dir: Path,
        budget: Optional[BudgetConfig] = None,
        semaphore: Optional[ConcurrencySemaphore] = None,
        redactor: Optional[Redactor] = None,
    ) -> None:
        self.sandbox = sandbox
        self.agent = agent
        self.sensors = sensors
        self.bundle_version = bundle_version
        self.artifacts_dir = artifacts_dir
        self.budget = budget or BudgetConfig()
        self.semaphore = semaphore or ConcurrencySemaphore(max_concurrent=8)
        self.redactor = redactor or Redactor()

    def _dispatch_tool(self, call: ToolCall, logger: JsonlEventLogger, turn_idx: int) -> ToolResult:
        t0 = time.monotonic()
        try:
            call.validate()
            if call.name == "read_file":
                content = self.sandbox.read_file(str(call.arguments["path"]))
                res = ToolResult(call.call_id, call.name, True, content, duration_ms=(time.monotonic() - t0) * 1000.0)
            elif call.name == "write_file":
                self.sandbox.write_file(str(call.arguments["path"]), str(call.arguments["content"]))
                res = ToolResult(
                    call.call_id,
                    call.name,
                    True,
                    f"wrote {call.arguments['path']}",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            elif call.name == "list_files":
                files = self.sandbox.list_files(str(call.arguments.get("path", ".")))
                res = ToolResult(
                    call.call_id,
                    call.name,
                    True,
                    json.dumps(files),
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            elif call.name == "run_command":
                cmd = call.arguments["command"]
                timeout = call.arguments.get("timeout_secs")
                sres = self.sandbox.run_command(cmd, timeout_secs=timeout)
                ok = sres.exit_code == 0 and not sres.timed_out and not sres.denied
                err = None
                if sres.denied:
                    err = sres.denial_reason or "sandbox denied"
                elif sres.timed_out:
                    err = f"command timed out after {timeout or self.sandbox.config.command_timeout_secs}s"
                elif sres.exit_code != 0:
                    err = sres.stderr.strip() or f"exit_code={sres.exit_code}"
                res = ToolResult(
                    call.call_id,
                    call.name,
                    ok,
                    sres.stdout,
                    error=err,
                    denied=sres.denied,
                    duration_ms=sres.duration_ms,
                )
            else:
                res = ToolResult(call.call_id, call.name, False, "", error=f"unknown tool {call.name}")
        except SandboxDeniedError as exc:
            res = ToolResult(
                call.call_id,
                call.name,
                False,
                "",
                error=str(exc),
                denied=True,
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        except Exception as exc:
            res = ToolResult(
                call.call_id,
                call.name,
                False,
                "",
                error=str(exc),
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )

        logger.emit(
            "harness",
            "tool_result",
            {
                "call_id": res.call_id,
                "name": res.name,
                "ok": res.ok,
                "denied": res.denied,
                "error": res.error,
                "duration_ms": round(res.duration_ms, 2),
            },
            turn_index=turn_idx,
        )
        return res

    def _save_checkpoint(self, path: Path, state: Dict[str, Any]) -> None:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.redactor.redact_obj(state), indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)

    def run_task(
        self,
        *,
        task_id: str,
        prompt: str,
        run_id: Optional[str] = None,
        resume_from: Optional[Path] = None,
    ) -> RunReport:
        rid = run_id or f"run-{uuid.uuid4().hex[:10]}"
        run_dir = self.artifacts_dir / rid
        run_dir.mkdir(parents=True, exist_ok=True)
        log_path = run_dir / "trajectory.jsonl"
        checkpoint_path = run_dir / "checkpoint.json"

        logger = JsonlEventLogger(
            log_path,
            run_id=rid,
            bundle_version=self.bundle_version,
            redactor=self.redactor,
        )

        # Wire sandbox denials into the same redacted JSONL stream
        prev_hook = self.sandbox._event_hook
        self.sandbox._event_hook = lambda etype, payload: logger.emit("sandbox", etype, payload)

        start_mono = time.monotonic()
        messages: List[Dict[str, Any]] = [{"role": "user", "content": prompt}]
        start_turn = 0
        total_in = 0
        total_cached = 0
        total_out = 0
        total_cost = 0.0
        saw_sandbox_denial = False
        saw_timeout = False
        failure_category = FailureCategory.NONE
        error_summary: Optional[str] = None
        last_sensors: Optional[SensorSuiteReport] = None

        if resume_from is not None and resume_from.exists():
            saved = json.loads(resume_from.read_text(encoding="utf-8"))
            messages = list(saved.get("messages", messages))
            start_turn = int(saved.get("completed_turns", 0))
            total_in = int(saved.get("input_tokens", 0))
            total_cached = int(saved.get("cached_input_tokens", 0))
            total_out = int(saved.get("output_tokens", 0))
            total_cost = float(saved.get("cost_usd", 0.0))
            logger.emit("harness", "resume_checkpoint", {"resumed_at_turn": start_turn})

        logger.emit(
            "harness",
            "run_start",
            {"task_id": task_id, "agent": self.agent.label, "bundle_version": self.bundle_version},
        )

        turns_executed = start_turn
        try:
            with self.semaphore.slot():
                for turn_idx in range(start_turn + 1, self.budget.max_turns + 1):
                    elapsed = time.monotonic() - start_mono
                    if elapsed > self.budget.max_run_wall_secs:
                        failure_category = FailureCategory.TIMEOUT
                        error_summary = f"run wall-clock cap exceeded ({self.budget.max_run_wall_secs}s)"
                        break

                    rem_tokens = self.budget.max_tokens - (total_in + total_out)
                    rem_cost = self.budget.max_cost_usd - total_cost
                    if rem_tokens <= 0 or rem_cost <= 0:
                        failure_category = FailureCategory.BUDGET_EXCEEDED
                        error_summary = "per-task token or cost budget exceeded"
                        break

                    req = AgentTurnRequest(
                        run_id=rid,
                        task_id=task_id,
                        turn_index=turn_idx,
                        messages=list(messages),
                        tool_schemas=TOOL_SCHEMAS,
                        remaining_token_budget=rem_tokens,
                        remaining_cost_usd=rem_cost,
                    )

                    try:
                        resp = self.agent.next_turn(req)
                        resp.validate()
                    except BreakerOpenError as exc:
                        failure_category = FailureCategory.INFRA_BREAKER
                        error_summary = str(exc)
                        logger.emit("harness", "breaker_rejected", {"error": str(exc)}, turn_index=turn_idx)
                        break
                    except TimeoutError as exc:
                        failure_category = FailureCategory.TIMEOUT
                        error_summary = str(exc)
                        logger.emit("harness", "agent_timeout", {"error": str(exc)}, turn_index=turn_idx)
                        break
                    except Exception as exc:
                        failure_category = FailureCategory.INFRA_BREAKER
                        error_summary = str(exc)
                        logger.emit("harness", "agent_error", {"error": str(exc)}, turn_index=turn_idx)
                        break

                    turns_executed = turn_idx
                    total_in += resp.usage.input_tokens
                    total_cached += resp.usage.cached_input_tokens
                    total_out += resp.usage.output_tokens
                    total_cost += resp.usage.cost_usd

                    logger.emit(
                        "agent",
                        "turn_response",
                        {
                            "model_id": resp.model_id,
                            "adapter_id": resp.adapter_id,
                            "tool_calls": [tc.name for tc in resp.tool_calls],
                            "done": resp.done,
                            "input_tokens": resp.usage.input_tokens,
                            "cached_input_tokens": resp.usage.cached_input_tokens,
                            "output_tokens": resp.usage.output_tokens,
                            "cost_usd": resp.usage.cost_usd,
                            "latency_ms": resp.latency_ms,
                        },
                        turn_index=turn_idx,
                    )

                    assistant_msg: Dict[str, Any] = {
                        "role": "assistant",
                        "content": resp.assistant_text,
                    }
                    if resp.tool_calls:
                        assistant_msg["tool_calls"] = [
                            {"id": tc.call_id, "name": tc.name, "input": tc.arguments}
                            for tc in resp.tool_calls
                        ]
                    messages.append(assistant_msg)

                    wrote_code = False
                    for tc in resp.tool_calls:
                        logger.emit(
                            "harness",
                            "tool_call",
                            {"call_id": tc.call_id, "name": tc.name, "arguments": tc.arguments},
                            turn_index=turn_idx,
                        )
                        tres = self._dispatch_tool(tc, logger, turn_idx)
                        if tc.name == "write_file" and tres.ok:
                            wrote_code = True
                        if tres.denied:
                            saw_sandbox_denial = True
                        if tres.error and "timed out" in tres.error:
                            saw_timeout = True
                        messages.append(
                            {
                                "role": "tool",
                                "call_id": tres.call_id,
                                "name": tres.name,
                                "ok": tres.ok,
                                "content": tres.output if tres.ok else (tres.error or "error"),
                            }
                        )

                    if wrote_code or resp.done:
                        last_sensors = self.sensors.run(self.sandbox)
                        logger.emit(
                            "harness",
                            "sensor_report",
                            {
                                "execution_order": last_sensors.execution_order,
                                "compile": last_sensors.compile.passed,
                                "behaviour": last_sensors.behaviour.passed,
                                "style": last_sensors.style.passed,
                                "grpo_reward": last_sensors.grpo_reward,
                                "compile_msg": last_sensors.compile.message,
                                "behaviour_msg": last_sensors.behaviour.message,
                                "style_msg": last_sensors.style.message,
                            },
                            turn_index=turn_idx,
                        )
                        if not last_sensors.all_passed:
                            messages.append(
                                {
                                    "role": "user",
                                    "content": (
                                        f"Sensor feedback: compile={last_sensors.compile.passed} "
                                        f"({last_sensors.compile.message}); "
                                        f"behaviour={last_sensors.behaviour.passed} "
                                        f"({last_sensors.behaviour.message}); "
                                        f"style={last_sensors.style.passed} "
                                        f"({last_sensors.style.message})"
                                    ),
                                }
                            )

                    self._save_checkpoint(
                        checkpoint_path,
                        {
                            "run_id": rid,
                            "task_id": task_id,
                            "completed_turns": turns_executed,
                            "input_tokens": total_in,
                            "cached_input_tokens": total_cached,
                            "output_tokens": total_out,
                            "cost_usd": total_cost,
                            "messages": messages,
                        },
                    )

                    if resp.done or (last_sensors is not None and last_sensors.all_passed):
                        break

                if last_sensors is None and failure_category == FailureCategory.NONE:
                    last_sensors = self.sensors.run(self.sandbox)
        finally:
            self.sandbox._event_hook = prev_hook

        compile_ok = last_sensors.compile.passed if last_sensors else False
        behaviour_ok = last_sensors.behaviour.passed if last_sensors else False
        style_ok = last_sensors.style.passed if last_sensors else False
        grpo_reward = last_sensors.grpo_reward if last_sensors else 0.0
        passed = failure_category == FailureCategory.NONE and compile_ok and behaviour_ok and style_ok

        if not passed and failure_category == FailureCategory.NONE:
            if saw_sandbox_denial:
                failure_category = FailureCategory.SANDBOX_DENIAL
                error_summary = "operation denied by sandbox boundary"
            elif saw_timeout:
                failure_category = FailureCategory.TIMEOUT
                error_summary = "command timed out inside sandbox"
            elif not compile_ok:
                failure_category = FailureCategory.COMPILE
                error_summary = last_sensors.compile.message if last_sensors else "compile failed"
            elif not behaviour_ok:
                failure_category = FailureCategory.BEHAVIOUR
                error_summary = last_sensors.behaviour.message if last_sensors else "behaviour failed"
            elif not style_ok:
                failure_category = FailureCategory.STYLE
                error_summary = last_sensors.style.message if last_sensors else "style failed"
            else:
                failure_category = FailureCategory.WRONG_ANSWER
                error_summary = "task did not pass"

        wall_ms = (time.monotonic() - start_mono) * 1000.0
        report = RunReport(
            run_id=rid,
            task_id=task_id,
            agent_label=self.agent.label,
            bundle_version=self.bundle_version,
            passed=passed,
            failure_category=failure_category,
            turns=turns_executed,
            compile_passed=compile_ok,
            behaviour_passed=behaviour_ok,
            style_passed=style_ok,
            grpo_reward=grpo_reward,
            input_tokens=total_in,
            cached_input_tokens=total_cached,
            output_tokens=total_out,
            cost_usd=total_cost,
            wall_time_ms=wall_ms,
            trajectory_path=str(log_path),
            error_summary=error_summary,
        )
        logger.emit("harness", "run_complete", report.to_dict(), turn_index=turns_executed)
        return report
