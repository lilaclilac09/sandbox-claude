"""Explicit, versioned contracts for all four layer interfaces."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


CONTRACT_VERSION = "1.0.0"


class FailureCategory(str, Enum):
    NONE = "none"
    SANDBOX_DENIAL = "sandbox_denial"
    TOOL_ERROR = "tool_error"
    COMPILE = "compile"
    BEHAVIOUR = "behaviour"
    STYLE = "style"
    TIMEOUT = "timeout"
    INFRA_BREAKER = "infra_breaker"
    BUDGET_EXCEEDED = "budget_exceeded"
    WRONG_ANSWER = "wrong_answer"


@dataclass(frozen=True)
class ToolCall:
    call_id: str
    name: str
    arguments: Dict[str, Any]

    def validate(self) -> None:
        if not self.call_id or not isinstance(self.call_id, str):
            raise ValueError("ToolCall.call_id must be a non-empty string")
        if self.name not in ("read_file", "write_file", "run_command", "list_files"):
            raise ValueError(f"Unsupported tool name: {self.name}")
        if not isinstance(self.arguments, dict):
            raise ValueError("ToolCall.arguments must be a dict")


@dataclass(frozen=True)
class ToolResult:
    call_id: str
    name: str
    ok: bool
    output: str
    error: Optional[str] = None
    denied: bool = False
    duration_ms: float = 0.0


@dataclass(frozen=True)
class TokenUsage:
    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0


@dataclass(frozen=True)
class AgentTurnRequest:
    run_id: str
    task_id: str
    turn_index: int
    messages: List[Dict[str, Any]]
    tool_schemas: List[Dict[str, Any]]
    remaining_token_budget: int
    remaining_cost_usd: float
    contract_version: str = CONTRACT_VERSION


@dataclass(frozen=True)
class AgentTurnResponse:
    assistant_text: str
    tool_calls: List[ToolCall] = field(default_factory=list)
    done: bool = False
    usage: TokenUsage = field(default_factory=TokenUsage)
    latency_ms: float = 0.0
    model_id: str = ""
    adapter_id: str = "off"
    contract_version: str = CONTRACT_VERSION

    def validate(self) -> None:
        if self.contract_version != CONTRACT_VERSION:
            raise ValueError(
                f"Contract version mismatch: expected {CONTRACT_VERSION}, got {self.contract_version}"
            )
        for tc in self.tool_calls:
            tc.validate()


@dataclass
class RunReport:
    run_id: str
    task_id: str
    agent_label: str
    bundle_version: str
    passed: bool
    failure_category: FailureCategory
    turns: int
    compile_passed: bool
    behaviour_passed: bool
    style_passed: bool
    grpo_reward: float
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    cost_usd: float
    wall_time_ms: float
    trajectory_path: str
    error_summary: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "task_id": self.task_id,
            "agent_label": self.agent_label,
            "bundle_version": self.bundle_version,
            "passed": self.passed,
            "failure_category": self.failure_category.value,
            "turns": self.turns,
            "sensors": {
                "compile": self.compile_passed,
                "behaviour": self.behaviour_passed,
                "style": self.style_passed,
            },
            "grpo_reward": self.grpo_reward,
            "tokens": {
                "input": self.input_tokens,
                "cached_input": self.cached_input_tokens,
                "output": self.output_tokens,
            },
            "cost_usd": round(self.cost_usd, 6),
            "wall_time_ms": round(self.wall_time_ms, 2),
            "trajectory_path": self.trajectory_path,
            "error_summary": self.error_summary,
        }
