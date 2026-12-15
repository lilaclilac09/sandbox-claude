"""Ordered sensor pipeline: compile -> behaviour -> style (immutable order) + GRPO rewards."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Sequence

from sandbox.runner import SandboxRunner


@dataclass(frozen=True)
class SensorResult:
    name: str
    passed: bool
    skipped: bool
    message: str
    duration_ms: float = 0.0


@dataclass(frozen=True)
class SensorSuiteReport:
    compile: SensorResult
    behaviour: SensorResult
    style: SensorResult
    execution_order: List[str] = field(default_factory=list)
    grpo_reward: float = 0.0

    @property
    def all_passed(self) -> bool:
        return self.compile.passed and self.behaviour.passed and self.style.passed


def compute_grpo_reward(
    compile_passed: bool,
    behaviour_passed: bool,
    style_passed: bool,
    *,
    behaviour_weight: float = 0.85,
    style_bonus: float = 0.15,
) -> float:
    """Deterministic scalar GRPO reward from ordered sensors.

    - Compile fail -> 0.0 (behaviour and style cannot rescue broken code)
    - Compile + behaviour pass -> behaviour_weight (default 0.85)
    - Compile + behaviour + style pass -> behaviour_weight + style_bonus (1.0)
    """
    if not compile_passed:
        return 0.0
    if not behaviour_passed:
        return 0.0
    return round(behaviour_weight + (style_bonus if style_passed else 0.0), 4)


class SensorPipeline:
    """Executes compile -> behaviour -> style strictly in order with short-circuiting."""

    def __init__(
        self,
        *,
        compile_cmd: Optional[Sequence[str]] = None,
        behaviour_cmd: Optional[Sequence[str]] = None,
        style_check: Optional[Callable[[Path], tuple[bool, str]]] = None,
        behaviour_weight: float = 0.85,
        style_bonus: float = 0.15,
    ) -> None:
        self.compile_cmd = list(compile_cmd) if compile_cmd else None
        self.behaviour_cmd = list(behaviour_cmd) if behaviour_cmd else None
        self.style_check = style_check or self._default_python_style_check
        self.behaviour_weight = behaviour_weight
        self.style_bonus = style_bonus

    @staticmethod
    def _default_python_compile(sandbox: SandboxRunner) -> SensorResult:
        py_files = [f for f in sandbox.list_files(".") if f.endswith(".py")]
        if not py_files:
            return SensorResult("compile", True, False, "no python files to compile")
        for rel in py_files:
            src = sandbox.read_file(rel)
            try:
                ast.parse(src, filename=rel)
            except SyntaxError as exc:
                return SensorResult("compile", False, False, f"SyntaxError in {rel}:{exc.lineno}: {exc.msg}")
        return SensorResult("compile", True, False, f"compiled {len(py_files)} python file(s)")

    @staticmethod
    def _default_python_style_check(workspace: Path) -> tuple[bool, str]:
        issues: List[str] = []
        for path in sorted(workspace.rglob("*.py")):
            if ".git" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            for idx, line in enumerate(text.splitlines(), start=1):
                if "\t" in line:
                    issues.append(f"{path.name}:{idx}: tab indentation")
                if line.endswith(" ") or line.endswith("\t"):
                    issues.append(f"{path.name}:{idx}: trailing whitespace")
                if len(line) > 120:
                    issues.append(f"{path.name}:{idx}: line length {len(line)} > 120")
            if text and not text.endswith("\n"):
                issues.append(f"{path.name}: missing trailing newline")
        if issues:
            return False, "; ".join(issues[:5])
        return True, "style clean"

    def run(self, sandbox: SandboxRunner) -> SensorSuiteReport:
        order: List[str] = []

        # 1. Compile sensor (always first)
        order.append("compile")
        if self.compile_cmd:
            res = sandbox.run_command(self.compile_cmd)
            compile_res = SensorResult(
                "compile",
                passed=(res.exit_code == 0 and not res.timed_out and not res.denied),
                skipped=False,
                message=(res.stdout + res.stderr).strip() or f"exit={res.exit_code}",
                duration_ms=res.duration_ms,
            )
        else:
            compile_res = self._default_python_compile(sandbox)

        if not compile_res.passed:
            beh_res = SensorResult("behaviour", False, True, "skipped: compile failed")
            sty_res = SensorResult("style", False, True, "skipped: compile failed")
            return SensorSuiteReport(
                compile=compile_res,
                behaviour=beh_res,
                style=sty_res,
                execution_order=order,
                grpo_reward=0.0,
            )

        # 2. Behaviour sensor (only after compile passes)
        order.append("behaviour")
        if self.behaviour_cmd:
            res = sandbox.run_command(self.behaviour_cmd)
            beh_res = SensorResult(
                "behaviour",
                passed=(res.exit_code == 0 and not res.timed_out and not res.denied),
                skipped=False,
                message=(res.stdout + res.stderr).strip() or f"exit={res.exit_code}",
                duration_ms=res.duration_ms,
            )
        else:
            beh_res = SensorResult("behaviour", True, False, "no behaviour command configured")

        if not beh_res.passed:
            sty_res = SensorResult("style", False, True, "skipped: behaviour failed")
            return SensorSuiteReport(
                compile=compile_res,
                behaviour=beh_res,
                style=sty_res,
                execution_order=order,
                grpo_reward=0.0,
            )

        # 3. Style sensor (only after compile and behaviour pass)
        order.append("style")
        ok, msg = self.style_check(sandbox.workspace)
        sty_res = SensorResult("style", passed=ok, skipped=False, message=msg)

        reward = compute_grpo_reward(
            compile_res.passed,
            beh_res.passed,
            sty_res.passed,
            behaviour_weight=self.behaviour_weight,
            style_bonus=self.style_bonus,
        )
        return SensorSuiteReport(
            compile=compile_res,
            behaviour=beh_res,
            style=sty_res,
            execution_order=order,
            grpo_reward=reward,
        )
