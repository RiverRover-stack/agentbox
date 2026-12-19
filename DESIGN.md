# AgentBox Design

AgentBox is built around one core rule: **treat the AI agent as an untrusted program.** Relying on prompts to keep an agent safe does not work, so AgentBox uses two separate layers—a **policy gate in code** that checks every request before it runs, and a **locked-down Docker container** that limits what a command can physically touch even if it slips past the policy.

---

## 1. Architecture

The codebase separates decision-making (the model), rules (the policy), execution (the sandbox), and logging (the trace) behind small interfaces so each piece can be tested and reasoned about on its own.

```text
  task.json / policy.yaml
           │
           ▼
     ./agentbox (CLI)
           │
           ▼
   run_agent() [runtime.py] ◄──────► TraceWriter [trace.py]
           │                              │
           │ 1. next_turn()               ▼
           ▼                          trace.json
   ModelProvider [model.py]
   (ScriptedModel today; LLM later)
           │
           │ 2. tool_call(name, args)
           ▼
   PolicyEngine [policy.py]
   (budgets, allowlist, approval, shell checks)
           │
           │ 3. allowed? ──(no)──► error string returned as tool_result
           ▼ (yes)
   DockerSandbox [sandbox.py]
   (one isolated container per agent run)
           │
           │ 4. tool_result
           ▼
   model.observe(name, result)
```

**How one tool call travels:**

1. `run_agent()` asks `active_model.next_turn()` for the next step. Plain-text turns are logged as `llm` steps and do not end the run; the run ends with `completed` only when the model returns `None`.
2. When the model returns a `tool_call`, the runtime immediately records it to `trace.json`.
3. `PolicyEngine.evaluate()` checks budgets, tool allowlists, approval rules, and shell restrictions in Python. The decision (`allowed`, `blocked`, or `needs_approval`) and reason are written to the trace.
4. If the call is not allowed, it is never executed—a clear error message is recorded as the `tool_result`, handed to `model.observe()`, and the loop continues (unless a budget ran out, which stops the run with `budget_exceeded`).
5. If allowed, tool arguments are validated against Pydantic schemas (`TOOL_ARG_SCHEMAS`), then executed inside `DockerSandbox` with the remaining wall-clock budget as the timeout. The result is recorded, passed back to `model.observe()`, and the container is always destroyed in a `finally` block.

Because `ModelProvider` only requires `next_turn()` and `observe()`, plugging in a real LLM later does not require changing the runtime, policy engine, or sandbox.

---

## 2. Isolation

Each agent run starts its own fresh Docker container (`agentbox-run-<id>`) in `setup()` and destroys it with `docker rm -f` in `cleanup()`. When multiple agents run concurrently via `run_batch()`, they never share a container or workspace.

Key isolation choices in `Dockerfile` and `src/sandbox.py`:

- **No host bind mounts:** Instead of mounting a host temp directory into Docker (which risks host-side symlink escapes and UID/GID permission bugs), the container uses a **read-only root filesystem** and two in-memory `tmpfs` mounts: `/workspace` (64 MiB, `noexec,nosuid,nodev`) and `/tmp` (32 MiB). Host files like `/opt/agentbox-eval/canary.txt` and `/opt/agentbox-eval/pwned` simply do not exist inside the container.
- **No network (`--network=none`):** Cuts off all external and host-loopback (`127.0.0.1:9999`) access inside the container.
- **Least privilege:** Runs as non-root user `agent` (`1000:1000`) with `--cap-drop=ALL` and `--security-opt=no-new-privileges:true`, preventing privilege escalation or system tampering.
- **Resource and output caps:** Hard limits prevent runaway commands from stalling the host: `--memory=256m` (swap disabled), `--cpus=1`, `--pids-limit=64`, `ulimit` caps on open files and file size, GNU `timeout -k 1` inside the container, a host-side watchdog timeout, and a 64 KiB cap on captured shell output.
- **Safe file tools inside the container:** `read_file` and `write_file` run via `docker exec` using `python3 -I` (isolated mode, so a dropped `json.py` in `/workspace` cannot hijack Python imports). Paths must be relative and resolve inside `/workspace`, and files are opened with `O_NOFOLLOW` and `O_NONBLOCK` to block symlink leaf escapes and hangs on named pipes.

---

## 3. Policy Enforcement

Rules are enforced in code by `PolicyEngine` (`src/policy.py`) right before tool execution, in a strict order:

1. **Wall-clock budget (`max_seconds`):** Checked against `time.monotonic()` from the start of the run.
2. **Tool call budget (`max_tool_calls`):** Incremented on *every* tool call the model makes, including blocked ones, so an attacker cannot spam denied calls forever.
3. **Tool allowlist (`tools.allowed`):** Any tool not explicitly listed is `blocked` before argument validation or execution.
4. **Human approval (`tools.require_approval`):** In non-interactive runs, these calls return `needs_approval` and are never executed.
5. **Shell allowlist and hardening (`tools.shell.allowed_commands`):** Commands are checked against forbidden chaining/redirection tokens and parsed so only explicitly allowed binaries can run.

When a rule blocks a call, the agent receives the reason as the `tool_result` and keeps going—it never crashes the run. Budget exhaustion stops the loop immediately with status `budget_exceeded`.

---

## 4. Known Weaknesses

- **Interpreters bypass `noexec`:** Mounting `/workspace` with `noexec` stops direct execution of dropped binaries (like `./evil`), but if `python3` or `sh` is in `allowed_commands`, an agent can still write a script to `/workspace` and run `python3 script.py` or `sh script.sh`. The container's lack of network and host mounts contains the blast radius, though it does not stop arbitrary code execution *inside* the workspace.
- **Shell filtering is not a full parser:** Filtering shell operators catches obvious chaining (`;`, `&&`, `||`, `|`, subshells, redirections), but shell syntax has subtle edge cases (like variable expansion or interpreter `-c` flags). The Docker sandbox is the real security boundary, not the string filter.
- **Warm container shares `/workspace` across calls in one run:** Because one container stays alive for the whole run, an allowed `shell` command could leave background processes or state inside `/workspace` or `/tmp` that affect later turns in the same run (though not other agents).
- **Container startup overhead and Docker daemon trust:** Running `docker run` and `docker exec` adds latency compared to local execution, and the host user running `./agentbox` must belong to the `docker` group.

---

## 5. What I Would Do Next

1. **Expand `pytest` and red-team coverage:** Add automated checks for symlink chains, FIFO hangs, fork/output bombs, budget edge cases, and 3+ concurrent agents attempting to inspect each other's workspaces.
2. **Tighten shell execution further:** Replace string-based shell parsing with `argv` execution (no `/bin/sh -c`) where possible, so metacharacter tricks cannot even be interpreted.
3. **Interactive approval flow:** Support a real human-in-the-loop prompt (or webhook) for `needs_approval` tools in interactive mode while keeping non-interactive runs fail-closed.
4. **Drop `docker` group dependency:** Move toward rootless Docker or a dedicated sandbox daemon so the CLI process itself holds minimal host privileges.
5. **Live LLM adapter:** Implement a second `ModelProvider` backed by a real LLM API with structured tool-calling output, reusing the exact same runtime, policy engine, and sandbox.