"""Agent providers implementing the Harness <-> Agent Messages contract."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from harness.contracts import (
    AgentTurnRequest,
    AgentTurnResponse,
    TokenUsage,
    ToolCall,
)
from harness.resilience import ResilientNetworkClient


@dataclass(frozen=True)
class Pricing:
    input_per_million: float
    cached_input_per_million: float
    output_per_million: float

    def compute_usd(self, input_tokens: int, cached_tokens: int, output_tokens: int) -> float:
        return (
            (input_tokens / 1_000_000.0) * self.input_per_million
            + (cached_tokens / 1_000_000.0) * self.cached_input_per_million
            + (output_tokens / 1_000_000.0) * self.output_per_million
        )


INKLING_PRICING = Pricing(input_per_million=0.30, cached_input_per_million=0.03, output_per_million=1.00)
CLAUDE_BASELINE_PRICING = Pricing(input_per_million=3.00, cached_input_per_million=0.30, output_per_million=15.00)


@dataclass(frozen=True)
class AdapterConfig:
    model_id: str = "thinkingmachines/Inkling-2-Mini"
    adapter_id: str = "pi-adapter-v1"
    system_prompt: str = "You are a disciplined coding agent inside a Seatbelt sandbox."
    pricing: Pricing = INKLING_PRICING


class LoopbackMessagesProvider:
    """Anthropic-compatible Messages provider talking strictly over loopback + resilience client."""

    def __init__(
        self,
        *,
        label: str,
        proxy_base_url: str,
        upstream_origin: str,
        config: AdapterConfig,
        network_client: Optional[ResilientNetworkClient] = None,
    ) -> None:
        self.label = label
        self.proxy_base_url = proxy_base_url.rstrip("/")
        self.upstream_origin = upstream_origin.rstrip("/")
        self.config = config
        self.client = network_client or ResilientNetworkClient()

    def next_turn(self, request: AgentTurnRequest) -> AgentTurnResponse:
        t0 = time.monotonic()
        payload = {
            "model": self.config.model_id,
            "adapter": self.config.adapter_id,
            "system": self.config.system_prompt,
            "max_tokens": min(2048, max(64, request.remaining_token_budget)),
            "tools": request.tool_schemas,
            "messages": request.messages,
        }
        headers = {
            "Content-Type": "application/json",
            "X-KeyShield-Origin": self.upstream_origin,
            "anthropic-version": "2023-06-01",
            # Dummy token only; KeyShieldProxy strips it and injects the real key outside Seatbelt
            "Authorization": "Bearer sandbox-dummy-token",
        }
        resp = self.client.request(
            "POST",
            f"{self.proxy_base_url}/v1/messages",
            body=json.dumps(payload).encode("utf-8"),
            headers=headers,
            idempotent=True,
        )
        if resp.status >= 400:
            raise RuntimeError(f"Model API HTTP {resp.status}: {resp.body.decode('utf-8', 'replace')}")

        data = json.loads(resp.body.decode("utf-8"))
        text_parts: List[str] = []
        tool_calls: List[ToolCall] = []

        for block in data.get("content", []):
            btype = block.get("type")
            if btype == "text":
                text_parts.append(str(block.get("text", "")))
            elif btype == "tool_use":
                tool_calls.append(
                    ToolCall(
                        call_id=str(block.get("id", f"tc-{request.turn_index}")),
                        name=str(block["name"]),
                        arguments=dict(block.get("input", {})),
                    )
                )

        usage_raw = data.get("usage", {})
        in_tok = int(usage_raw.get("input_tokens", 0))
        cached_tok = int(usage_raw.get("cache_read_input_tokens", 0))
        out_tok = int(usage_raw.get("output_tokens", 0))
        cost = self.config.pricing.compute_usd(in_tok, cached_tok, out_tok)
        stop_reason = data.get("stop_reason", "")
        done = (not tool_calls) or (stop_reason == "end_turn")

        return AgentTurnResponse(
            assistant_text="\n".join(text_parts),
            tool_calls=tool_calls,
            done=done,
            usage=TokenUsage(
                input_tokens=in_tok,
                cached_input_tokens=cached_tok,
                output_tokens=out_tok,
                cost_usd=cost,
            ),
            latency_ms=(time.monotonic() - t0) * 1000.0,
            model_id=str(data.get("model", self.config.model_id)),
            adapter_id=self.config.adapter_id,
        )


class DeterministicScriptedAgent:
    """Offline deterministic agent for unit, contract, and acceptance test environments."""

    def __init__(
        self,
        *,
        label: str,
        model_id: str,
        adapter_id: str,
        pricing: Pricing,
        turn_fn: Callable[[AgentTurnRequest], AgentTurnResponse],
    ) -> None:
        self.label = label
        self.model_id = model_id
        self.adapter_id = adapter_id
        self.pricing = pricing
        self._turn_fn = turn_fn

    def next_turn(self, request: AgentTurnRequest) -> AgentTurnResponse:
        return self._turn_fn(request)
