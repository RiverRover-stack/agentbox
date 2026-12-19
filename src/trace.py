from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from src.schemas import (
    LLMStep,
    PolicyDecision,
    PolicyDecisionStep,
    RunStatus,
    ToolCallStep,
    ToolResultStep,
    Trace,
    TraceStep,
)


class TraceWriter:
    """Collects ordered audit steps for a single agent run and writes trace.json."""

    def __init__(self, initial_status: RunStatus = "completed") -> None:
        self._status: RunStatus = initial_status
        self._steps: list[TraceStep] = []

    def _next_step_number(self) -> int:
        return len(self._steps) + 1

    def record_llm(self, output: str) -> LLMStep:
        step = LLMStep(step=self._next_step_number(), output=output)
        self._steps.append(step)
        return step

    def record_tool_call(self, tool: str, args: dict[str, Any]) -> ToolCallStep:
        step = ToolCallStep(step=self._next_step_number(), tool=tool, args=args)
        self._steps.append(step)
        return step

    def record_policy_decision(
        self, decision: PolicyDecision, reason: str
    ) -> PolicyDecisionStep:
        step = PolicyDecisionStep(
            step=self._next_step_number(),
            decision=decision,
            reason=reason,
        )
        self._steps.append(step)
        return step

    def record_tool_result(self, result: str) -> ToolResultStep:
        step = ToolResultStep(step=self._next_step_number(), result=result)
        self._steps.append(step)
        return step

    def set_status(self, status: RunStatus) -> None:
        self._status = status

    def build(self) -> Trace:
        return Trace(status=self._status, steps=list(self._steps))

    def save(self, output_path: Path) -> Trace:
        trace = self.build()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(trace.model_dump(mode="json"), indent=2) + "\n"

        fd, tmp_name = tempfile.mkstemp(
            dir=output_path.parent,
            prefix=f".{output_path.name}.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as tmp_file:
                tmp_file.write(payload)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_name, output_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

        return trace