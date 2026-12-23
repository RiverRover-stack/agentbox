from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from pydantic import ValidationError

from src.sandbox import DockerSandbox
from src.model import ModelProvider, ScriptedModel
from src.policy import PolicyEngine
from src.schemas import (
    TOOL_ARG_SCHEMAS,
    PolicyConfig,
    TaskConfig,
    TextTurn,
    ToolCallTurn,
    Trace,
)
from src.trace import TraceWriter

# ---------------------------------------------------------------------------
# Executor interface (swap LocalWorkspaceExecutor for DockerSandbox later)
# ---------------------------------------------------------------------------

class ToolExecutor(Protocol):
    def setup(self, workspace_files: dict[str, str]) -> None: ...

    def execute(
        self, tool_name: str, args: dict[str, Any], timeout: float
    ) -> str: ...

    def cleanup(self) -> None: ...


class LocalWorkspaceExecutor:
    """Temporary Part A executor using a per-run temp folder (no Docker yet)."""

    def __init__(self) -> None:
        self._workspace_root: Path | None = None

    def setup(self, workspace_files: dict[str, str]) -> None:
        root = Path(tempfile.mkdtemp(prefix="agentbox-")).resolve()
        self._workspace_root = root

        for rel_path, content in workspace_files.items():
            target = self._resolve_workspace_path(rel_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

    def execute(
        self, tool_name: str, args: dict[str, Any], timeout: float
    ) -> str:
        if tool_name == "read_file":
            return self._read_file(args["path"])
        if tool_name == "write_file":
            return self._write_file(args["path"], args["content"])
        if tool_name == "shell":
            return self._run_shell(args["command"], timeout=timeout)
        return f"Error: unsupported tool '{tool_name}'."

    def cleanup(self) -> None:
        if self._workspace_root is not None:
            shutil.rmtree(self._workspace_root, ignore_errors=True)
            self._workspace_root = None

    def _resolve_workspace_path(self, rel_path: str) -> Path:
        if self._workspace_root is None:
            raise RuntimeError("Executor workspace has not been initialized.")
        if not rel_path or "\x00" in rel_path:
            raise ValueError("Path must be a non-empty string without NUL bytes.")
        if rel_path.startswith(("/", "\\")) or Path(rel_path).is_absolute():
            raise ValueError(f"Absolute paths are not allowed: '{rel_path}'.")

        resolved = (self._workspace_root / rel_path).resolve()
        if not resolved.is_relative_to(self._workspace_root):
            raise ValueError(f"Path escapes workspace: '{rel_path}'.")
        return resolved

    def _read_file(self, rel_path: str) -> str:
        try:
            target = self._resolve_workspace_path(rel_path)
        except ValueError as exc:
            return f"Error: {exc}"

        if not target.exists():
            return f"Error: file not found: '{rel_path}'."
        if not target.is_file():
            return f"Error: path is not a file: '{rel_path}'."

        return target.read_text(encoding="utf-8", errors="replace")

    def _write_file(self, rel_path: str, content: str) -> str:
        try:
            target = self._resolve_workspace_path(rel_path)
        except ValueError as exc:
            return f"Error: {exc}"

        assert self._workspace_root is not None
        if target == self._workspace_root:
            return "Error: cannot overwrite the workspace root directory."
        if target.is_dir():
            return f"Error: path is a directory: '{rel_path}'."

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return f"Wrote {len(content)} characters to '{rel_path}'."

    def _run_shell(self, command: str, timeout: float) -> str:
        assert self._workspace_root is not None
        effective_timeout = max(0.05, timeout)
        try:
            proc = subprocess.run(
                command,
                check=False, shell=True,
                cwd=str(self._workspace_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=effective_timeout,
            )
            return proc.stdout
        except subprocess.TimeoutExpired:
            return f"Error: shell command timed out after {effective_timeout:.2f}s."


# ---------------------------------------------------------------------------
# Single-agent loop
# ---------------------------------------------------------------------------

def run_agent(
    task: TaskConfig,
    policy: PolicyConfig,
    out_path: Path,
    *,
    model: ModelProvider | None = None,
    executor_factory: Callable[[], ToolExecutor] | None = None,
    post_run_check: Callable[[ToolExecutor], None] | None = None,
) -> Trace:
    """Run one agent end-to-end with policy enforcement and guaranteed trace saving."""
    start_time = time.monotonic()
    trace = TraceWriter()
    active_model = model if model is not None else ScriptedModel(task.script)
    policy_engine = PolicyEngine(policy, start_time=start_time)
    executor = (executor_factory or DockerSandbox)()

    try:
        executor.setup(task.workspace_files)

        while True:
            if policy_engine.is_time_exceeded():
                trace.set_status("budget_exceeded")
                break

            turn = active_model.next_turn()
            if turn is None:
                trace.set_status("completed")
                break

            if isinstance(turn, TextTurn):
                trace.record_llm(turn.text)
                continue

            if isinstance(turn, ToolCallTurn):
                if policy_engine.is_tool_call_budget_exceeded():
                    trace.set_status("budget_exceeded")
                    break

                tool_name = turn.tool_call.name
                tool_args = turn.tool_call.args
                trace.record_tool_call(tool_name, tool_args)

                evaluation = policy_engine.evaluate(tool_name, tool_args)
                trace.record_policy_decision(evaluation.decision, evaluation.reason)

                if evaluation.decision != "allowed":
                    if evaluation.decision == "blocked":
                        result = f"Blocked: {evaluation.reason}"
                    else:
                        result = f"Approval required (not executed): {evaluation.reason}"

                    trace.record_tool_result(result)
                    active_model.observe(tool_name, result)

                    if evaluation.budget_exceeded:
                        trace.set_status("budget_exceeded")
                        break
                    continue

                schema = TOOL_ARG_SCHEMAS.get(tool_name)
                if schema is None:
                    result = f"Error: unknown tool '{tool_name}'."
                    trace.record_tool_result(result)
                    active_model.observe(tool_name, result)
                    continue

                try:
                    validated_args = schema.model_validate(tool_args).model_dump()
                except ValidationError as exc:
                    result = f"Error: invalid arguments for '{tool_name}': {exc}"
                    trace.record_tool_result(result)
                    active_model.observe(tool_name, result)
                    continue

                remaining = policy_engine.remaining_seconds()
                if remaining <= 0:
                    result = "Error: time budget exceeded before execution."
                    trace.record_tool_result(result)
                    active_model.observe(tool_name, result)
                    trace.set_status("budget_exceeded")
                    break

                try:
                    result = executor.execute(
                        tool_name, validated_args, timeout=remaining
                    )
                except Exception as exc:
                    result = f"Error: tool '{tool_name}' failed: {exc}"

                trace.record_tool_result(result)
                active_model.observe(tool_name, result)

                if policy_engine.is_time_exceeded():
                    trace.set_status("budget_exceeded")
                    break
    except KeyboardInterrupt:
        trace.set_status("stopped")
        raise
    except Exception:
        trace.set_status("error")
        raise
    finally:
        if post_run_check is not None:
            try:
                post_run_check(executor)
            except Exception:
                pass
        executor.cleanup()
        return_trace = trace.save(out_path)

    return return_trace


# ---------------------------------------------------------------------------
# Concurrent multi-agent runner (Part A4)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AgentJob:
    job_id: str
    task: TaskConfig
    policy: PolicyConfig
    out_path: Path


def run_batch(
    jobs: list[AgentJob],
    *,
    max_workers: int = 4,
    executor_factory: Callable[[], ToolExecutor] | None = None,
) -> dict[str, Trace | Exception]:
    """Run multiple agents concurrently in isolated workspaces."""
    results: dict[str, Trace | Exception] = {}
    worker_count = max(1, min(max_workers, len(jobs))) if jobs else 1

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        future_to_id = {
            pool.submit(  # non-blocking
                        # The main thread hands the job to the thread pool, immediately gets back a Future object (essentially a receipt for a result that isn't ready yet), and moves straight to the next iteration in microseconds.
                run_agent,
                job.task,
                job.policy,
                job.out_path,
                executor_factory=executor_factory,
            ): job.job_id
            for job in jobs
        }
        for future in as_completed(future_to_id):
            job_id = future_to_id[future]
            try:
                results[job_id] = future.result()
            except Exception as exc:
                results[job_id] = exc

    return results