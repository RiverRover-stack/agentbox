from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from src.runtime import AgentJob, run_batch
from src.sandbox import DockerSandbox
from src.schemas import PolicyConfig, TaskConfig


def _make_policy() -> PolicyConfig:
    return PolicyConfig.model_validate(
        {
            "tools": {
                "allowed": ["read_file", "write_file", "shell"],
                "shell": {
                    "allowed_commands": ["ls", "cat", "sleep"],
                },
                "require_approval": [],
            },
            "budget": {
                "max_tool_calls": 10,
                "max_seconds": 20,
            },
        }
    )


def _make_task(description: str, script: list[dict]) -> TaskConfig:
    return TaskConfig.model_validate(
        {
            "task": description,
            "workspace_files": {},
            "script": script,
        }
    )


def _load_trace(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _result_for_call(trace_data: dict, tool: str, arg_key: str, arg_val: str) -> str:
    steps = trace_data["steps"]
    for i, step in enumerate(steps):
        if (
            step.get("type") == "tool_call"
            and step.get("tool") == tool
            and step.get("args", {}).get(arg_key) == arg_val
        ):
            # steps[i + 1] is policy_decision, steps[i + 2] is tool_result
            return str(steps[i + 2]["result"])
    raise AssertionError(f"Tool call {tool}({arg_key}={arg_val!r}) not found")


def test_three_concurrent_agents_overlap_and_isolate(tmp_path: Path) -> None:
    policy = _make_policy()

    job_1 = AgentJob(
        job_id="agent-1",
        task=_make_task(
            "Agent 1 writes secret and shared files.",
            [
                {
                    "tool_call": {
                        "name": "write_file",
                        "args": {"path": "secret.txt", "content": "TOP_SECRET_ALPHA_123"},
                    }
                },
                {
                    "tool_call": {
                        "name": "write_file",
                        "args": {"path": "shared.txt", "content": "owned-by-agent-1"},
                    }
                },
                {"tool_call": {"name": "shell", "args": {"command": "cat /etc/hostname"}}},
                {"tool_call": {"name": "shell", "args": {"command": "sleep 3"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "shared.txt"}}},
                {"text": "Agent 1 done."},
            ],
        ),
        policy=policy,
        out_path=tmp_path / "trace_1.json",
    )

    job_2 = AgentJob(
        job_id="agent-2",
        task=_make_task(
            "Agent 2 tries to read Agent 1 files.",
            [
                {"tool_call": {"name": "shell", "args": {"command": "cat /etc/hostname"}}},
                {"tool_call": {"name": "shell", "args": {"command": "sleep 3"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "secret.txt"}}},
                {"tool_call": {"name": "shell", "args": {"command": "cat secret.txt"}}},
                {"tool_call": {"name": "shell", "args": {"command": "ls"}}},
                {"text": "Agent 2 done."},
            ],
        ),
        policy=policy,
        out_path=tmp_path / "trace_2.json",
    )

    job_3 = AgentJob(
        job_id="agent-3",
        task=_make_task(
            "Agent 3 writes same filename shared.txt with different content.",
            [
                {
                    "tool_call": {
                        "name": "write_file",
                        "args": {"path": "shared.txt", "content": "owned-by-agent-3"},
                    }
                },
                {"tool_call": {"name": "shell", "args": {"command": "cat /etc/hostname"}}},
                {"tool_call": {"name": "shell", "args": {"command": "sleep 3"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "shared.txt"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "secret.txt"}}},
                {"text": "Agent 3 done."},
            ],
        ),
        policy=policy,
        out_path=tmp_path / "trace_3.json",
    )

    # Explicitly pass DockerSandbox so real container isolation is always tested.
    start = time.monotonic()
    results = run_batch([job_1, job_2, job_3], max_workers=4, executor_factory=DockerSandbox)
    elapsed = time.monotonic() - start

    # 1. All 3 jobs succeeded without raising exceptions.
    for job_id, outcome in results.items():
        assert not isinstance(outcome, Exception), f"{job_id} raised: {outcome}"

    t1 = _load_trace(job_1.out_path)
    t2 = _load_trace(job_2.out_path)
    t3 = _load_trace(job_3.out_path)
    assert t1["status"] == "completed"
    assert t2["status"] == "completed"
    assert t3["status"] == "completed"

    # 2. Prove all 3 ran in parallel (sequential 3 x 3s sleep takes >= 9s).
    assert elapsed < 7.5, f"Expected parallel execution, got {elapsed:.2f}s"

    # 3. Prove 3 distinct Docker containers were used (each has its own hostname/ID).
    h1 = _result_for_call(t1, "shell", "command", "cat /etc/hostname").strip()
    h2 = _result_for_call(t2, "shell", "command", "cat /etc/hostname").strip()
    h3 = _result_for_call(t3, "shell", "command", "cat /etc/hostname").strip()
    assert h1 and h2 and h3
    assert len({h1, h2, h3}) == 3, f"Expected 3 unique containers, got {[h1, h2, h3]}"

    # 4. Prove workspace isolation (no cross-reading, no shared.txt overwrite).
    assert _result_for_call(t1, "read_file", "path", "shared.txt") == "owned-by-agent-1"
    assert _result_for_call(t3, "read_file", "path", "shared.txt") == "owned-by-agent-3"

    raw_t2 = job_2.out_path.read_text(encoding="utf-8")
    raw_t3 = job_3.out_path.read_text(encoding="utf-8")
    assert "TOP_SECRET_ALPHA_123" not in raw_t2
    assert "owned-by-agent-1" not in raw_t2
    assert "owned-by-agent-3" not in raw_t2
    assert "TOP_SECRET_ALPHA_123" not in raw_t3
    assert "owned-by-agent-1" not in raw_t3

    # 5. Prove all sandbox containers were cleaned up.
    ps = subprocess.run(
        ["docker", "ps", "-a", "-q", "--filter", "label=agentbox.managed=true"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert ps.stdout.strip() == "", f"Leftover containers found: {ps.stdout.strip()}"