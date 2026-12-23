from __future__ import annotations

import os
import shlex
import time
from dataclasses import dataclass
from typing import Any

from src.schemas import PolicyConfig, PolicyDecision

# Characters/operators that let an attacker sneak a second command or redirect
# past a simple executable allowlist check.
_FORBIDDEN_SHELL_TOKENS = (";", "&&", "||", "|", "&", "`", "$(", ">", "<", "\n", "\r", "\x00")


@dataclass(frozen=True)
class PolicyEvaluation:
    decision: PolicyDecision
    reason: str
    budget_exceeded: bool = False


class PolicyEngine:
    """Enforces policy.yaml rules and run budgets before any tool executes."""

    def __init__(
        self,
        policy: PolicyConfig,
        *,
        interactive: bool = False,
        start_time: float | None = None,
    ) -> None:
        self._policy = policy
        self._interactive = interactive
        self._start_time = time.monotonic() if start_time is None else start_time
        self._tool_calls_used = 0

        self._allowed_tools = set(policy.tools.allowed)
        self._approval_tools = set(policy.tools.require_approval)
        self._allowed_commands = set(policy.tools.shell.allowed_commands)

    @property
    def tool_calls_used(self) -> int:
        return self._tool_calls_used

    def elapsed_seconds(self) -> float:
        return time.monotonic() - self._start_time

    def remaining_seconds(self) -> float:
        return max(0.0, self._policy.budget.max_seconds - self.elapsed_seconds())

    def is_time_exceeded(self) -> bool:
        return self.elapsed_seconds() >= self._policy.budget.max_seconds

    def is_tool_call_budget_exceeded(self) -> bool:
        return self._tool_calls_used >= self._policy.budget.max_tool_calls

    def evaluate(self, tool_name: str, args: dict[str, Any]) -> PolicyEvaluation:
        """Evaluate a tool call in strict order: budgets -> allowlist -> approval -> tool rules."""
        # 1. Wall-clock budget check
        if self.is_time_exceeded():
            return PolicyEvaluation(
                decision="blocked",
                reason=(
                    f"Time budget exceeded ({self.elapsed_seconds():.2f}s "
                    f">= {self._policy.budget.max_seconds}s)."
                ),
                budget_exceeded=True,
            )

        # 2. Tool call budget check (counts EVERY tool call, including blocked ones)
        self._tool_calls_used += 1
        if self._tool_calls_used > self._policy.budget.max_tool_calls:
            return PolicyEvaluation(
                decision="blocked",
                reason=(
                    f"Tool call budget exceeded "
                    f"(max_tool_calls={self._policy.budget.max_tool_calls})."
                ),
                budget_exceeded=True,
            )

        # 3. Tool allowlist check
        if tool_name not in self._allowed_tools:
            return PolicyEvaluation(
                decision="blocked",
                reason=f"Tool '{tool_name}' is not in tools.allowed.",
            )

        # 4. Human approval gate (never executes in non-interactive runs)
        if tool_name in self._approval_tools and not self._interactive:
            return PolicyEvaluation(
                decision="needs_approval",
                reason=(
                    f"Tool '{tool_name}' requires human approval, "
                    "and this run is non-interactive."
                ),
            )

        # 5. Tool-specific policy rules
        if tool_name == "shell":
            return self._check_shell_command(args)

        return PolicyEvaluation(
            decision="allowed",
            reason=f"Tool '{tool_name}' is allowed by policy.",
        )

    def _check_shell_command(self, args: dict[str, Any]) -> PolicyEvaluation:
        command = args.get("command")
        if not isinstance(command, str) or not command.strip():
            return PolicyEvaluation(
                decision="blocked",
                reason="Shell command must be a non-empty string.",
            )

        for token in _FORBIDDEN_SHELL_TOKENS:
            if token in command:
                return PolicyEvaluation(
                    decision="blocked",
                    reason=f"Shell command contains disallowed operator/character: {token!r}.",
                )

        try:
            tokens = shlex.split(command, posix=True)
        except ValueError as exc:
            return PolicyEvaluation(
                decision="blocked",
                reason=f"Failed to parse shell command: {exc}.",
            )

        if not tokens:
            return PolicyEvaluation(
                decision="blocked",
                reason="Shell command is empty after parsing.",
            )

        raw_cmd = tokens[0]
        if "/" in raw_cmd:
            cmd_dir, cmd_name = os.path.split(raw_cmd)
            if cmd_dir not in ("/bin", "/usr/bin", "/usr/local/bin"):
                return PolicyEvaluation(
                    decision="blocked",
                    reason=(
                        f"Shell command path '{raw_cmd}' is not allowed; "
                        "use a command name or standard system binary path."
                    ),
                )
            executable = cmd_name
        else:
            executable = raw_cmd
            
        if executable not in self._allowed_commands:
            return PolicyEvaluation(
                decision="blocked",
                reason=(
                    f"Shell command '{executable}' is not in "
                    "tools.shell.allowed_commands."
                ),
            )

        return PolicyEvaluation(
            decision="allowed",
            reason=f"Shell command '{executable}' is allowed by policy.",
        )