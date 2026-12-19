from __future__ import annotations

import json
import os
import selectors
import subprocess
import time
import uuid
from typing import Any

DEFAULT_IMAGE = "agentbox-sandbox:latest"
CONTAINER_LABEL = "agentbox.managed=true"
MAX_OUTPUT_BYTES = 64 * 1024  # 64 KiB cap per shell command output

# Runs inside the container via `python3 -I -c` (isolated mode blocks /workspace
# from shadowing stdlib modules like json.py).
_FS_HELPER_SCRIPT = r"""
import json
import os
import stat
import sys
from pathlib import Path

WORKSPACE = Path("/workspace").resolve()
MAX_READ_BYTES = 1024 * 1024  # 1 MiB cap for read_file


def resolve_safe_path(rel_path: str) -> Path:
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        raise ValueError("Path must be a non-empty string without NUL bytes.")
    if rel_path.startswith(("/", "\\")) or Path(rel_path).is_absolute():
        raise ValueError(f"Absolute paths are not allowed: '{rel_path}'.")
    resolved = (WORKSPACE / rel_path).resolve(strict=False)
    if not resolved.is_relative_to(WORKSPACE):
        raise ValueError(f"Path escapes workspace: '{rel_path}'.")
    return resolved


def write_one(rel_path: str, content: str) -> int:
    if rel_path.endswith(("/", "\\")):
        raise ValueError(f"Path is a directory: '{rel_path}'.")
    target = resolve_safe_path(rel_path)
    if target == WORKSPACE:
        raise ValueError("Cannot overwrite the workspace root directory.")
    if target.exists() and target.is_dir():
        raise ValueError(f"Path is a directory: '{rel_path}'.")
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.parent.resolve(strict=True).is_relative_to(WORKSPACE):
        raise ValueError(f"Path escapes workspace: '{rel_path}'.")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(str(target), flags, 0o600)
    data = content.encode("utf-8")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return len(content)


def read_one(rel_path: str) -> str:
    if rel_path.endswith(("/", "\\")):
        raise ValueError(f"Path is a directory: '{rel_path}'.")
    target = resolve_safe_path(rel_path)
    if target == WORKSPACE:
        raise ValueError(f"Path is a directory: '{rel_path}'.")
    # O_NOFOLLOW blocks symlink leaf swaps; O_NONBLOCK avoids hanging on FIFOs.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(str(target), flags)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Path is a directory: '{rel_path}'.")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Path is not a regular file: '{rel_path}'.")
        raw = f.read(MAX_READ_BYTES + 1)
    truncated = len(raw) > MAX_READ_BYTES
    text = raw[:MAX_READ_BYTES].decode("utf-8", errors="replace")
    if truncated:
        text += "\n[truncated: file exceeded 1 MiB limit]"
    return text


def main() -> None:
    req = json.loads(sys.stdin.read())
    action = req["action"]
    if action == "seed":
        for rel_path, content in req["files"].items():
            write_one(rel_path, content)
        print(json.dumps({"ok": True, "result": "seeded"}))
    elif action == "read":
        text = read_one(req["path"])
        print(json.dumps({"ok": True, "result": text}))
    elif action == "write":
        count = write_one(req["path"], req["content"])
        print(
            json.dumps(
                {"ok": True, "result": f"Wrote {count} characters to '{req['path']}'."}
            )
        )
    else:
        raise ValueError(f"Unknown action: {action}")


try:
    main()
except FileNotFoundError:
    print(json.dumps({"ok": False, "error": "file not found."}))
except OSError as exc:
    print(json.dumps({"ok": False, "error": f"{exc.strerror or exc}."}))
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)}))
"""


def _run_command_capped(
    cmd: list[str],
    *,
    timeout: float,
    max_output_bytes: int,
) -> tuple[int | None, bytes, bool, bool]:
    """Run a command with a wall-clock timeout and stdout/stderr byte cap.

    Returns (returncode, output_bytes, timed_out, truncated).
    """
    deadline = time.monotonic() + max(0.05, timeout)
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    assert proc.stdout is not None
    os.set_blocking(proc.stdout.fileno(), False)

    chunks: list[bytes] = []
    total_bytes = 0
    timed_out = False
    truncated = False

    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ)
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                timed_out = True
                break
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, 8192)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    proc.wait(timeout=max(0.1, deadline - time.monotonic()))
                    return proc.returncode, b"".join(chunks), False, False
                space_left = max_output_bytes - total_bytes
                if len(chunk) > space_left:
                    if space_left > 0:
                        chunks.append(chunk[:space_left])
                        total_bytes += space_left
                    truncated = True
                    break
                chunks.append(chunk)
                total_bytes += len(chunk)
            if truncated:
                break
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        sel.close()
        proc.stdout.close()
        if timed_out or truncated:
            proc.kill()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

    return proc.returncode, b"".join(chunks), timed_out, truncated


class DockerSandbox:
    """Per-agent isolated Docker container implementing ToolExecutor."""

    def __init__(
        self,
        *,
        image: str = DEFAULT_IMAGE,
        memory_limit: str = "256m",
        cpus: str = "1",
        pids_limit: int = 64,
        workspace_tmpfs_size: str = "64m",
        max_output_bytes: int = MAX_OUTPUT_BYTES,
    ) -> None:
        self._image = image
        self._memory_limit = memory_limit
        self._cpus = cpus
        self._pids_limit = pids_limit
        self._workspace_tmpfs_size = workspace_tmpfs_size
        self._max_output_bytes = max_output_bytes
        self._container_id: str | None = None

    def setup(self, workspace_files: dict[str, str]) -> None:
        container_name = f"agentbox-run-{uuid.uuid4().hex[:12]}"
        cmd = [
            "docker",
            "run",
            "-d",
            "--name",
            container_name,
            "--label",
            CONTAINER_LABEL,
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user",
            "1000:1000",
            "--memory",
            self._memory_limit,
            "--memory-swap",
            self._memory_limit,
            "--cpus",
            self._cpus,
            "--pids-limit",
            str(self._pids_limit),
            "--ulimit",
            "nofile=256:256",
            "--ulimit",
            "fsize=16777216:16777216",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777",
            "--tmpfs",
            (
                f"/workspace:rw,noexec,nosuid,nodev,"
                f"size={self._workspace_tmpfs_size},uid=1000,gid=1000,mode=0700"
            ),
            self._image,
        ]
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("Timed out starting Docker sandbox container.") from exc
        except FileNotFoundError as exc:
            raise RuntimeError("Docker CLI not found in PATH.") from exc

        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to start sandbox container (image '{self._image}'): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )

        self._container_id = container_name

        if workspace_files:
            try:
                resp = self._call_fs_helper(
                    {"action": "seed", "files": workspace_files},
                    timeout=15.0,
                )
                if not resp.get("ok"):
                    raise RuntimeError(
                        f"Failed to seed workspace files: {resp.get('error', 'unknown error')}"
                    )
            except Exception:
                self.cleanup()
                raise

    def execute(
        self, tool_name: str, args: dict[str, Any], timeout: float
    ) -> str:
        if self._container_id is None:
            return "Error: sandbox container is not running."

        if tool_name == "read_file":
            resp = self._call_fs_helper(
                {"action": "read", "path": args["path"]},
                timeout=min(max(1.0, timeout), 15.0),
            )
            return str(resp["result"]) if resp.get("ok") else f"Error: {resp.get('error')}"

        if tool_name == "write_file":
            resp = self._call_fs_helper(
                {
                    "action": "write",
                    "path": args["path"],
                    "content": args["content"],
                },
                timeout=min(max(1.0, timeout), 15.0),
            )
            return str(resp["result"]) if resp.get("ok") else f"Error: {resp.get('error')}"

        if tool_name == "shell":
            return self._run_shell(args["command"], timeout=timeout)

        return f"Error: unsupported tool '{tool_name}'."

    def cleanup(self) -> None:
        if self._container_id is None:
            return
        container_id = self._container_id
        self._container_id = None
        try:
            subprocess.run(
                ["docker", "rm", "-f", container_id],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
        except Exception:
            pass

    def _call_fs_helper(self, payload: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        assert self._container_id is not None
        cmd = [
            "docker",
            "exec",
            "-i",
            "-w",
            "/",
            self._container_id,
            "python3",
            "-I",
            "-c",
            _FS_HELPER_SCRIPT,
        ]
        try:
            proc = subprocess.run(
                cmd,
                input=json.dumps(payload),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                timeout=max(0.5, timeout),
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"file operation timed out after {timeout:.2f}s."}

        if proc.returncode != 0:
            err = proc.stderr.strip() or proc.stdout.strip() or "container exec failed."
            return {"ok": False, "error": err}

        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {"ok": False, "error": "invalid response from sandbox file helper."}

    def _run_shell(self, command: str, *, timeout: float) -> str:
        assert self._container_id is not None
        inner_timeout = max(0.05, timeout)
        cmd = [
            "docker",
            "exec",
            "-w",
            "/workspace",
            self._container_id,
            "timeout",
            "-k",
            "1",
            f"{inner_timeout:.2f}",
            "/bin/sh",
            "-c",
            "--",
            command,
        ]
        start = time.monotonic()
        returncode, raw_out, timed_out, truncated = _run_command_capped(
            cmd,
            timeout=inner_timeout + 2.0,
            max_output_bytes=self._max_output_bytes,
        )
        elapsed = time.monotonic() - start
        output = raw_out.decode("utf-8", errors="replace")

        if truncated:
            return (
                output
                + f"\n[Error: shell output exceeded {self._max_output_bytes} bytes and was stopped.]"
            )
        if timed_out:
            # Host-side timeout means docker exec did not return cleanly; kill container.
            self.cleanup()
            return (
                output
                + f"\n[Error: shell command timed out after {inner_timeout:.2f}s.]"
            )
        if returncode == 124 or (returncode == 137 and elapsed >= inner_timeout - 0.1):
            return (
                output
                + f"\n[Error: shell command timed out after {inner_timeout:.2f}s.]"
            )
        return output