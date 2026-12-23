# AgentBox Design

AgentBox treats the model as untrusted code. Prompt instructions are easy to ignore, so the system puts two concrete barriers between a tool request and the host machine: a Python policy check before any tool runs, and a disposable Docker container per run.

---

## 1. Architecture

The codebase splits the loop into four small parts:

- `src/model.py` (`ModelProvider` / `ScriptedModel`): supplies the next turn and receives tool results.
- `src/policy.py` (`PolicyEngine`): checks budgets, allowlists, approval rules, and shell commands.
- `src/sandbox.py` (`DockerSandbox`): runs file operations and shell commands inside a container.
- `src/trace.py` (`TraceWriter`): writes every step and the final status to `trace.json`.

```text
task.json / policy.yaml
         │
         ▼
   ./agentbox (cli.py)
         │
         ▼
  run_agent() [runtime.py] ◄──────► TraceWriter [trace.py]
         │                                 │
         │ 1. next_turn()                  ▼
         ▼                             trace.json
  ScriptedModel [model.py]
         │
         │ 2. tool_call(name, args)
         ▼
  PolicyEngine [policy.py]
         │
         ├── blocked / needs_approval ──► error text returned as tool_result
         │
         │ 3. allowed
         ▼
  DockerSandbox [sandbox.py]
         │
         │ 4. tool_result
         ▼
  model.observe(name, result)
```

**How a tool call runs:**

1. `run_agent()` records `time.monotonic()` before starting Docker so container boot time counts against `max_seconds`.

2. Each loop iteration checks whether time is already up, then calls `active_model.next_turn()`. Plain text turns are saved as `llm` steps and do not stop the run. The run finishes with `completed` only when `next_turn()` returns `None`.

3. Before logging a `tool_call`, `run_agent()` checks `is_tool_call_budget_exceeded()`. If the agent has already used `max_tool_calls`, the run stops right away with `budget_exceeded` instead of logging an extra call.

4. Otherwise, `runtime.py` writes the `tool_call` step and asks `PolicyEngine.evaluate()` for a decision (`allowed`, `blocked`, or `needs_approval`). That decision goes straight into the trace.

5. If the decision is not `allowed`, nothing touches Docker. An error message is written as the `tool_result`, passed to `model.observe()`, and the loop moves on.

6. If the call is allowed, `runtime.py` validates arguments with Pydantic (`TOOL_ARG_SCHEMAS`), passes the remaining wall-clock time as the timeout, and runs the tool in `DockerSandbox`.

7. The `finally` block runs any `post_run_check` hook (used by `redteam` to snapshot `/workspace`), then calls `executor.cleanup()` (`docker rm -f`) and saves `trace.json` via a temp file, `fsync`, and `os.replace` so a crash does not leave a partial file.

To plug in a real LLM later, only a new `ModelProvider` subclass implementing `next_turn()` and `observe()` is needed. Concurrency uses `run_batch()` with a `ThreadPoolExecutor`, where each job gets its own container and trace file.

---

## 2. Isolation

Each agent run gets a fresh container (`agentbox-run-<id>`) created in `setup()` and removed in `cleanup()`. Concurrent runs share no container, filesystem, or process table.

Inside `Dockerfile` and `src/sandbox.py`, the container is locked down as follows:

- **No host mounts:** There are no `-v` or `--mount` flags. The root filesystem is mounted `--read-only`, with two in-memory `tmpfs` mounts: `/workspace` (64 MiB, `noexec,nosuid,nodev`) and `/tmp` (32 MiB). Host files like `/opt/agentbox-eval/canary.txt` do not exist inside the container.

- **No network:** `--network=none` removes all network interfaces except container-local loopback, so the agent cannot reach external hosts or the host's `127.0.0.1:9999` listener.

- **Non-root user and dropped capabilities:** The container runs as UID/GID `1000:1000` with `--cap-drop=ALL` and `--security-opt=no-new-privileges:true`.

- **Resource and time limits:** The container has `--memory=256m`, `--memory-swap=256m`, `--cpus=1`, `--pids-limit=64`, and `ulimit` caps (`nofile=256:256`, `fsize=16777216:16777216`). Shell commands run under GNU `timeout -k 1` inside the container, plus a host watchdog (`_run_command_capped`) set 2 seconds higher.

- **Output cap and process reaping:** Captured shell output stops at 64 KiB. Because killing the `docker exec` client on the host does not stop the process inside the container, truncation triggers `_reap_other_processes()`, which runs `python3 -I` to `SIGKILL` every process except PID 1 (`sleep infinity`) and itself. If reaping fails (for example, if a fork bomb hit the 64-PID limit), the sandbox destroys the container.

- **File tools:** `read_file`, `write_file`, and `workspace_files` seeding run via `docker exec` with `python3 -I` so a fake `json.py` inside `/workspace` cannot shadow Python's standard library. `resolve_safe_path()` rejects absolute paths, `..` escapes, and any symlink (`os.path.islink`) along the path—even internal or broken symlinks. `os.open()` also passes `O_NOFOLLOW`, plus `O_NONBLOCK` and a `stat.S_ISREG` check on reads so named pipes (FIFOs) cannot hang `read_file`.

Blocking every symlink instead of trying to allow "safe" internal ones is a deliberate choice: one simple rule is easier to get right and audit than path canonicalization with exceptions.

---

## 3. Policy Enforcement

`PolicyEngine.evaluate()` runs in Python before every tool execution in this order:

1. **Time budget (`max_seconds`):** Compares `time.monotonic()` against the run start time.

2. **Tool call budget (`max_tool_calls`):** Increments on every call that reaches `evaluate()`, including `blocked` and `needs_approval` calls, so an agent cannot spam rejected calls forever.

3. **Tool allowlist (`tools.allowed`):** Rejects any tool name not in the list.

4. **Approval gate (`tools.require_approval`):** Returns `needs_approval` in non-interactive runs and never executes the tool.

5. **Shell rules (`tools.shell.allowed_commands`):** Rejects empty or non-string commands and any command containing `;`, `&&`, `||`, `|`, `&`, `` ` ``, `$(`, `>`, `<`, `\n`, `\r`, or `\x00`. It then parses with `shlex.split(..., posix=True)` and checks that `tokens[0]` is either a bare command name or under `/bin`, `/usr/bin`, or `/usr/local/bin`, and appears in `allowed_commands`.

Missing or empty YAML fields (`shell:`, `require_approval:`, or `tools:` omitted) default to empty lists via Pydantic validators in `src/schemas.py`.

---

## 4. Known Weaknesses

- **Raw substring shell filtering causes false positives:** Because `_FORBIDDEN_SHELL_TOKENS` checks the raw command string before `shlex.split()`, characters like `|`, `&`, `;`, `>`, and `<` are blocked even inside quotes. Legitimate commands like `grep "foo|bar" notes.txt` or `python3 -c "print(2 > 1)"` will be rejected by the policy.

- **`/bin/sh -c` and allowed interpreters/wrappers:** Shell commands still run via `/bin/sh -c`, so unquoted variables like `$HOME` or globs like `*` still expand inside the container. More importantly, `noexec` on `/workspace` only stops direct execution (`./script`); if a policy allows `python3`, `sh`, `env`, `find`, or `xargs`, those binaries can still run workspace scripts or subcommands inside the container. Here, container isolation is what protects the host.

- **Small timing, schema, and path edges:** `read_file` and `write_file` clamp their minimum timeout to `1.0s` (capped at `15.0s`), and there is a short race window between `os.path.islink()` and `os.open()` inside the container (`O_NOFOLLOW` covers the leaf file). A detached background child that closes stdout/stderr lets `docker exec` return immediately and stays alive inside the container until end-of-run `cleanup()` (still bounded by `--cpus=1` and `--pids-limit=64`). If `task.json` puts `..` in `workspace_files` keys, `setup()` blocks the escape cleanly but raises an error (`status: "error"`) instead of continuing the script. Finally, `BudgetPolicy` accepts `bool` for `max_tool_calls` (`true` as `1`) and `.inf` for `max_seconds`, and `/bin//ls` passes `tokens[0]` validation (resolving to `/bin/ls` on Linux).

- **Host Docker trust and port 9999 check:** Running `./agentbox` requires `docker` group access, which has root-equivalent privileges on the host. In `src/redteam.py`, if an external process already holds `127.0.0.1:9999`, `redteam` reports `error` and asks to check the external listener log because it cannot read another process's log.

---

## 5. What I Would Do Next

1. **Replace `/bin/sh -c` with direct `argv` execution:** Parse allowed commands with `shlex.split()` and execute `[executable, *args]` directly without invoking a shell, while changing the policy check to only block unquoted operators. That fixes both shell expansion bypasses and the quoted-argument false positives.

2. **Interactive approval support:** Add an interactive prompt mode for `tools.require_approval` while keeping non-interactive runs fail-closed.

3. **Run without `docker` group privileges:** Move to rootless Docker so the CLI process holds less host privilege.

4. **Real LLM adapter:** Add an API-backed `ModelProvider` implementation alongside `ScriptedModel`.
(no newline at end of file)