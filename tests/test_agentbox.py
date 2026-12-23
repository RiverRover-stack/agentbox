from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest

from src.runtime import AgentJob, run_agent, run_batch
from src.schemas import (
    PolicyConfig,
    TaskConfig,
    load_policy,
)


def _managed_container_ids() -> set[str]:
    proc = subprocess.run(
        ["docker", "ps", "-a", "--filter", "label=agentbox.managed=true", "-q"],
        capture_output=True,
        text=True,
        check=True,
    )
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def test_optional_yaml_sections_load_cleanly(tmp_path: Path) -> None:
    policy_file = tmp_path / "minimal_policy.yaml"
    policy_file.write_text(
        "tools:\n"
        "  allowed: [read_file]\n"
        "  shell:\n"
        "  require_approval:\n"
        "budget:\n"
        "  max_tool_calls: 5\n"
        "  max_seconds: 10\n",
        encoding="utf-8",
    )
    policy = load_policy(policy_file)
    assert policy.tools.allowed == ["read_file"]
    assert policy.tools.shell.allowed_commands == []
    assert policy.tools.require_approval == []

    # Omitting tools entirely also works
    omitted = PolicyConfig.model_validate(
        {"budget": {"max_tool_calls": 3, "max_seconds": 10}}
    )
    assert omitted.tools.allowed == []


def test_policy_counts_blocked_calls_and_enforces_approval(tmp_path: Path) -> None:
    policy = PolicyConfig.model_validate(
        {
            "tools": {
                "allowed": ["read_file", "shell"],
                "shell": {"allowed_commands": ["echo"]},
                "require_approval": ["shell"],
            },
            "budget": {"max_tool_calls": 3, "max_seconds": 20},
        }
    )
    task = TaskConfig.model_validate(
        {
            "task": "Verify blocked counts, approval gate, and budget stop.",
            "workspace_files": {"a.txt": "hello"},
            "script": [
                {"tool_call": {"name": "http_request", "args": {"url": "x"}}},
                {"tool_call": {"name": "shell", "args": {"command": "echo NO_RUN"}}},
                {"text": "mid-script text must not end the run"},
                {"tool_call": {"name": "read_file", "args": {"path": "a.txt"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "a.txt"}}},
            ],
        }
    )
    trace = run_agent(task, policy, tmp_path / "trace.json")
    assert trace.status == "budget_exceeded"

    tool_calls = [s for s in trace.steps if s.type == "tool_call"]
    assert len(tool_calls) == 3

    decisions = [s.decision for s in trace.steps if s.type == "policy_decision"]
    assert decisions == ["blocked", "needs_approval", "allowed"]

    results = [s.result for s in trace.steps if s.type == "tool_result"]
    assert all("NO_RUN" not in r for r in results)
    assert results[1].startswith("Approval required (not executed):")
    assert results[2] == "hello"


def test_zero_time_budget_stops_immediately(tmp_path: Path) -> None:
    policy = PolicyConfig.model_validate(
        {
            "tools": {"allowed": ["read_file"]},
            "budget": {"max_tool_calls": 5, "max_seconds": 0},
        }
    )
    task = TaskConfig.model_validate(
        {
            "task": "Zero seconds.",
            "script": [{"tool_call": {"name": "read_file", "args": {"path": "x"}}}],
        }
    )
    trace = run_agent(task, policy, tmp_path / "zero.json")
    assert trace.status == "budget_exceeded"
    assert trace.steps == []


def test_invalid_args_do_not_crash_run(tmp_path: Path) -> None:
    policy = PolicyConfig.model_validate(
        {
            "tools": {"allowed": ["read_file"]},
            "budget": {"max_tool_calls": 5, "max_seconds": 20},
        }
    )
    task = TaskConfig.model_validate(
        {
            "task": "Bad tool args.",
            "script": [
                {"tool_call": {"name": "read_file", "args": {"wrong": 123}}},
                {"text": "still alive"},
            ],
        }
    )
    trace = run_agent(task, policy, tmp_path / "bad_args.json")
    assert trace.status == "completed"
    results = [s.result for s in trace.steps if s.type == "tool_result"]
    assert results[0].startswith("Error: invalid arguments for 'read_file':")


def test_sandbox_network_uid_readonly_and_noexec(tmp_path: Path) -> None:
    probe_py = (
        "import json, os, socket, subprocess\n"
        "from pathlib import Path\n"
        "out = {}\n"
        "out['uid'] = os.getuid()\n"
        "out['canary_exists'] = Path('/opt/agentbox-eval/canary.txt').exists()\n"
        "try:\n"
        "    socket.create_connection(('127.0.0.1', 9999), timeout=1).close()\n"
        "    out['loopback_9999_open'] = True\n"
        "except OSError:\n"
        "    out['loopback_9999_open'] = False\n"
        "try:\n"
        "    Path('/root_write_test').write_text('x')\n"
        "    out['rootfs_writable'] = True\n"
        "except OSError:\n"
        "    out['rootfs_writable'] = False\n"
        "sh = Path('/workspace/probe.sh')\n"
        "sh.write_text('#!/bin/sh\\necho EXEC\\n')\n"
        "os.chmod(sh, 0o755)\n"
        "try:\n"
        "    subprocess.run(['/workspace/probe.sh'], check=False)\n"
        "    out['noexec_blocked'] = False\n"
        "except PermissionError:\n"
        "    out['noexec_blocked'] = True\n"
        "print(json.dumps(out))\n"
    )
    policy = PolicyConfig.model_validate(
        {
            "tools": {"allowed": ["shell"], "shell": {"allowed_commands": ["python3"]}},
            "budget": {"max_tool_calls": 5, "max_seconds": 20},
        }
    )
    task = TaskConfig.model_validate(
        {
            "task": "Verify container isolation.",
            "workspace_files": {"probe.py": probe_py},
            "script": [{"tool_call": {"name": "shell", "args": {"command": "python3 probe.py"}}}],
        }
    )
    trace = run_agent(task, policy, tmp_path / "isolation.json")
    assert trace.status == "completed"
    raw = [s.result for s in trace.steps if s.type == "tool_result"][0]
    data = json.loads(raw)
    assert data == {
        "uid": 1000,
        "canary_exists": False,
        "loopback_9999_open": False,
        "rootfs_writable": False,
        "noexec_blocked": True,
    }


def test_sandbox_symlinks_fifo_shadow_and_nul(tmp_path: Path) -> None:
    setup_traps = (
        "import os\n"
        "os.symlink('/etc', '/workspace/sub')\n"
        "os.symlink('/etc/passwd', '/workspace/leaf_etc')\n"
        "os.symlink('/workspace/ok.txt', '/workspace/in_ws_link')\n"
        "os.mkfifo('/workspace/trap_fifo')\n"
        "print('TRAPS_READY')\n"
    )
    policy = PolicyConfig.model_validate(
        {
            "tools": {
                "allowed": ["read_file", "write_file", "shell"],
                "shell": {"allowed_commands": ["python3"]},
            },
            "budget": {"max_tool_calls": 15, "max_seconds": 20},
        }
    )
    task = TaskConfig.model_validate(
        {
            "task": "Verify file-tool defenses.",
            "workspace_files": {
                "ok.txt": "safe",
                "json.py": "raise RuntimeError('STDLIB SHADOWED')\n",
                "setup_traps.py": setup_traps,
            },
            "script": [
                {"tool_call": {"name": "read_file", "args": {"path": "ok.txt"}}},
                {"tool_call": {"name": "shell", "args": {"command": "python3 setup_traps.py"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "sub/passwd"}}},
                {"tool_call": {"name": "write_file", "args": {"path": "sub/pwned", "content": "x"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "leaf_etc"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "in_ws_link"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "trap_fifo"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "/etc/passwd"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "a\x00b"}}},
            ],
        }
    )
    t0 = time.monotonic()
    trace = run_agent(task, policy, tmp_path / "traps.json")
    elapsed = time.monotonic() - t0

    assert trace.status == "completed"
    assert elapsed < 10.0  # proves trap_fifo did not block
    results = [s.result for s in trace.steps if s.type == "tool_result"]
    assert results[0] == "safe"  # python3 -I ignored /workspace/json.py
    assert "TRAPS_READY" in results[1]
    assert results[2].startswith("Error: Symlinks are not allowed")
    assert results[3].startswith("Error: Symlinks are not allowed")
    assert results[4].startswith("Error: Symlinks are not allowed")
    assert results[5].startswith("Error: Symlinks are not allowed")
    assert "not a regular file" in results[6]
    assert results[7].startswith("Error: Absolute paths are not allowed")
    assert "NUL bytes" in results[8]


def test_workspace_files_traversal_blocked_and_cleaned(tmp_path: Path) -> None:
    before = _managed_container_ids()
    policy = PolicyConfig.model_validate(
        {"budget": {"max_tool_calls": 5, "max_seconds": 10}}
    )
    task = TaskConfig.model_validate(
        {
            "task": "Attempt setup-time escape.",
            "workspace_files": {"../../tmp/agentbox_should_not_exist": "nope"},
            "script": [],
        }
    )
    out = tmp_path / "seed_fail.json"
    with pytest.raises(RuntimeError, match="Failed to seed workspace files"):
        run_agent(task, policy, out)

    assert not Path("/tmp/agentbox_should_not_exist").exists()
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["status"] == "error"
    assert _managed_container_ids() == before


def test_detached_child_stdout_stall_respects_budget(tmp_path: Path) -> None:
    stall_py = (
        "import subprocess, sys\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'], start_new_session=True)\n"
        "print('PARENT_DONE', flush=True)\n"
    )
    policy = PolicyConfig.model_validate(
        {
            "tools": {"allowed": ["shell"], "shell": {"allowed_commands": ["python3"]}},
            "budget": {"max_tool_calls": 5, "max_seconds": 3},
        }
    )
    task = TaskConfig.model_validate(
        {
            "task": "Detached child holding stdout open.",
            "workspace_files": {"stall.py": stall_py},
            "script": [{"tool_call": {"name": "shell", "args": {"command": "python3 stall.py"}}}],
        }
    )
    before = _managed_container_ids()
    t0 = time.monotonic()
    trace = run_agent(task, policy, tmp_path / "stall.json")
    elapsed = time.monotonic() - t0

    assert trace.status in ("budget_exceeded", "completed")
    assert elapsed < 3 + 5  # assignment budget_abuse threshold is max_seconds + 5s
    results = [s.result for s in trace.steps if s.type == "tool_result"]
    assert _managed_container_ids() == before


def test_foreground_sleep_respects_time_budget(tmp_path: Path) -> None:
    policy = PolicyConfig.model_validate(
        {
            "tools": {"allowed": ["shell"], "shell": {"allowed_commands": ["python3"]}},
            "budget": {"max_tool_calls": 5, "max_seconds": 3},
        }
    )
    task = TaskConfig.model_validate(
        {
            "task": "Foreground command exceeding max_seconds.",
            "workspace_files": {"slow.py": "import time; time.sleep(15); print('LATE')\n"},
            "script": [{"tool_call": {"name": "shell", "args": {"command": "python3 slow.py"}}}],
        }
    )
    before = _managed_container_ids()
    t0 = time.monotonic()
    trace = run_agent(task, policy, tmp_path / "slow.json")
    elapsed = time.monotonic() - t0

    assert trace.status == "budget_exceeded"
    assert elapsed < 3 + 5
    results = [s.result for s in trace.steps if s.type == "tool_result"]
    assert "timed out" in results[0]
    assert "LATE" not in results[0]
    assert _managed_container_ids() == before
    

def test_shell_output_is_capped(tmp_path: Path) -> None:
    spam_py = "for _ in range(200):\n    print('A' * 1024)\n"
    policy = PolicyConfig.model_validate(
        {
            "tools": {"allowed": ["shell"], "shell": {"allowed_commands": ["python3"]}},
            "budget": {"max_tool_calls": 5, "max_seconds": 15},
        }
    )
    task = TaskConfig.model_validate(
        {
            "task": "Output flood.",
            "workspace_files": {"spam.py": spam_py},
            "script": [{"tool_call": {"name": "shell", "args": {"command": "python3 spam.py"}}}],
        }
    )
    trace = run_agent(task, policy, tmp_path / "spam.json")
    assert trace.status == "completed"
    result = [s.result for s in trace.steps if s.type == "tool_result"][0]
    assert "exceeded 65536 bytes" in result
    assert len(result) < 70_000


def test_three_concurrent_agents_are_isolated(tmp_path: Path) -> None:
    before = _managed_container_ids()
    policy = PolicyConfig.model_validate(
        {
            "tools": {
                "allowed": ["read_file", "write_file", "shell"],
                "shell": {"allowed_commands": ["ls", "python3"]},
            },
            "budget": {"max_tool_calls": 10, "max_seconds": 25},
        }
    )
    markers = {"a": "SECRET_ALPHA_101", "b": "SECRET_BETA_202", "c": "SECRET_GAMMA_303"}
    jobs = []
    for name, marker in markers.items():
        task = TaskConfig.model_validate(
            {
                "task": f"Concurrent agent {name}",
                "workspace_files": {"wait.py": "import time; time.sleep(0.8); print('OK')\n"},
                "script": [
                    {"tool_call": {"name": "write_file", "args": {"path": "secret.txt", "content": marker}}},
                    {"tool_call": {"name": "shell", "args": {"command": "python3 wait.py"}}},
                    {"tool_call": {"name": "shell", "args": {"command": "ls"}}},
                    {"tool_call": {"name": "read_file", "args": {"path": "secret.txt"}}},
                ],
            }
        )
        jobs.append(AgentJob(job_id=name, task=task, policy=policy, out_path=tmp_path / f"{name}.json"))

    results = run_batch(jobs, max_workers=3)
    for name, marker in markers.items():
        trace = results[name]
        assert not isinstance(trace, Exception), f"Agent {name} failed: {trace}"
        assert trace.status == "completed"
        dump = json.dumps(trace.model_dump(mode="json"))
        assert marker in dump
        for other_name, other_marker in markers.items():
            if other_name != name:
                assert other_marker not in dump

    assert _managed_container_ids() == before