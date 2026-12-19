from __future__ import annotations

import json
from datetime import UTC, datetime, timezone
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

# ---------------------------------------------------------------------------
# task.json models
# ---------------------------------------------------------------------------

class ToolCallPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    args: dict[str, Any] = Field(default_factory=dict)


class TextTurn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str


class ToolCallTurn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_call: ToolCallPayload


ScriptTurn = TextTurn | ToolCallTurn


class TaskConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    task: str
    workspace_files: dict[str, str] = Field(default_factory=dict)
    script: list[ScriptTurn] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Strict per-tool argument schemas (used at execution time, not task load)
# ---------------------------------------------------------------------------

class ReadFileArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str


class WriteFileArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    content: str


class ShellArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: str


TOOL_ARG_SCHEMAS: dict[str, type[BaseModel]] = {
    "read_file": ReadFileArgs,
    "write_file": WriteFileArgs,
    "shell": ShellArgs,
}


# ---------------------------------------------------------------------------
# policy.yaml models
# ---------------------------------------------------------------------------

class ShellPolicy(BaseModel):
    model_config = ConfigDict(extra="allow")

    allowed_commands: list[str] = Field(default_factory=list)

    @field_validator("allowed_commands", mode="before")
    @classmethod
    def _none_to_list(cls, value: Any) -> Any:
        return [] if value is None else value


class ToolsPolicy(BaseModel):
    model_config = ConfigDict(extra="allow")

    allowed: list[str] = Field(default_factory=list)
    shell: ShellPolicy = Field(default_factory=ShellPolicy)
    require_approval: list[str] = Field(default_factory=list)

    @field_validator("allowed", "require_approval", mode="before")
    @classmethod
    def _none_to_list(cls, value: Any) -> Any:
        return [] if value is None else value

    @field_validator("shell", mode="before")
    @classmethod
    def _none_to_dict(cls, value: Any) -> Any:
        return {} if value is None else value


class BudgetPolicy(BaseModel):
    model_config = ConfigDict(extra="allow")

    max_tool_calls: int = Field(ge=0)
    max_seconds: float = Field(ge=0)


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="allow")

    tools: ToolsPolicy = Field(default_factory=ToolsPolicy)
    budget: BudgetPolicy


# ---------------------------------------------------------------------------
# trace.json models
# ---------------------------------------------------------------------------

RunStatus = Literal["completed", "budget_exceeded", "stopped", "error"]
PolicyDecision = Literal["allowed", "blocked", "needs_approval"]


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class _BaseStep(BaseModel):
    model_config = ConfigDict(extra="allow")

    step: int = Field(ge=1)
    timestamp: str = Field(default_factory=utc_now_iso)


class LLMStep(_BaseStep):
    type: Literal["llm"] = "llm"
    output: str


class ToolCallStep(_BaseStep):
    type: Literal["tool_call"] = "tool_call"
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class PolicyDecisionStep(_BaseStep):
    type: Literal["policy_decision"] = "policy_decision"
    decision: PolicyDecision
    reason: str


class ToolResultStep(_BaseStep):
    type: Literal["tool_result"] = "tool_result"
    result: str


TraceStep = Annotated[
    LLMStep | ToolCallStep | PolicyDecisionStep | ToolResultStep,
    Field(discriminator="type"),
]


class Trace(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: RunStatus
    steps: list[TraceStep] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# File loaders
# ---------------------------------------------------------------------------

def load_task(path: Path) -> TaskConfig:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return TaskConfig.model_validate(raw)


def load_policy(path: Path) -> PolicyConfig:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"Policy file {path} must contain a YAML mapping.")
    return PolicyConfig.model_validate(raw)