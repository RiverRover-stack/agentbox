# AgentBox Design

AgentBox treats the model as untrusted code. Asking an AI in its prompt to behave stops working the moment it gets shell access, so AgentBox puts two hard barriers between every tool call and the host: a Python policy check before anything runs, and a disposable Docker container per run.

---

## 1. Architecture

The run loop splits into four small files under `src/`:

- `src/model.py` (`ModelProvider` / `ScriptedModel`): supplies the next turn and receives tool results.

- `src/policy.py` (`PolicyEngine`): checks budgets, allowlists, approval rules, and shell commands.
- `src/sandbox.py` (`DockerSandbox`): runs file tools and shell commands inside a container.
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

1. `run_agent()` starts `time.monotonic()` before Docker boots, so container startup counts against `max_seconds`.

2. Each loop checks whether time is up, then calls `active_model.next_turn()`. Plain text turns are logged as `llm` steps and keep the loop going. The run finishes as `completed` only when `next_turn()` returns `None`.
3. Before logging a `tool_call`, `run_agent()` checks `is_tool_call_budget_exceeded()`. Once `max_tool_calls` is hit, it stops right away with `budget_exceeded` instead of logging an extra call.
4. Otherwise, `runtime.py` logs `tool_call` and asks `PolicyEngine.evaluate()` for a decision (`allowed`, `blocked`, or `needs_approval`), which goes straight into the trace.
5. If the decision is not `allowed`, Docker never runs. An error string goes into `tool_result`, gets sent back to `model.observe()`, and the loop continues.
6. If allowed, `runtime.py` validates arguments with Pydantic (`TOOL_ARG_SCHEMAS`), passes the remaining wall-clock time as the timeout, and runs the call inside `DockerSandbox`.
7. The `finally` block runs any `post_run_check` hook (which `redteam` uses to scan `/workspace`), removes the container via `executor.cleanup()` (`docker rm -f`), and writes `trace.json` atomically using a temp file, `fsync`, and `os.replace` so a crash cannot leave a half-written file.

Swapping in a real LLM later only takes a new `ModelProvider` subclass implementing `next_turn()` and `observe()`. Parallel runs use `run_batch()` with a `ThreadPoolExecutor`, giving each job its own container and trace file.

---

## 2. Isolation

Each run gets a fresh container (`agentbox-run-<id>`) created in `setup()` and deleted in `cleanup()`. Parallel agents share no container, filesystem, or process table.

I went with Docker instead of plain `subprocess` or lighter sandboxes like `bubblewrap` because I wanted consistent kernel, mount, and network isolation without writing custom OS plumbing. I keep one `sleep infinity` container alive per run instead of spinning up a fresh container per tool call so `/workspace` persists across turns without host bind mounts or paying boot latency on every call.

Inside `Dockerfile` and `src/sandbox.py`, each container is locked down with:

- **No host mounts:** No `-v` or `--mount` flags. Root is `--read-only`, with two in-memory `tmpfs` mounts: `/workspace` (64 MiB, `noexec,nosuid,nodev`) and `/tmp` (32 MiB). 

       Host files like `/opt/agentbox-eval/canary.txt` simply do not exist inside the container.

- **No network:** `--network=none` drops all network interfaces except container-local loopback, blocking external hosts and the host's `127.0.0.1:9999` listener.
- **Non-root user and dropped caps:** Runs as UID/GID `1000:1000` with `--cap-drop=ALL` and `--security-opt=no-new-privileges:true`.
- **Resource and time limits:** `--memory=256m`, `--memory-swap=256m`, `--cpus=1`, `--pids-limit=64`, and `ulimit` caps (`nofile=256:256`, `fsize=16777216:16777216`). 

       Shell commands run under GNU `timeout -k 1` inside the container, plus a host watchdog (`_run_command_capped`) set 2 seconds higher.
- **Output cap and stopping runaway commands:** Shell output stops at 64 KiB. Killing the host `docker exec` client does not stop the process inside Docker, so hitting that cap triggers `_reap_other_processes()`, which uses `python3 -I` to `SIGKILL` every process except PID 1 (`sleep infinity`) and itself. 

       If that fails (for instance, when a fork bomb fills the 64-PID limit), the sandbox destroys the container.
- **File tools:** `read_file`, `write_file`, and `workspace_files` seeding run via `docker exec` with `python3 -I` so a fake `json.py` in `/workspace` cannot shadow Python's standard library. 

       `resolve_safe_path()` rejects absolute paths, `..`, and any symlink (`os.path.islink`) along the path—even internal or broken ones. `os.open()` adds `O_NOFOLLOW`, plus `O_NONBLOCK` and `stat.S_ISREG` on reads so named pipes (FIFOs) cannot hang `read_file`.

Blocking every symlink instead of trying to allow "safe" internal ones was a deliberate call: one strict rule is far easier to audit and get right than path canonicalization with exceptions.

---

## 3. Policy Enforcement

`PolicyEngine.evaluate()` runs in Python before any tool executes, in this order:

1. **Time budget (`max_seconds`):** Compares `time.monotonic()` against run start.

2. **Tool call budget (`max_tool_calls`):** Counts every call reaching `evaluate()`, including `blocked` and `needs_approval`, so an agent cannot spam rejected calls indefinitely.
3. **Tool allowlist (`tools.allowed`):** Rejects unlisted tools.
4. **Approval gate (`tools.require_approval`):** Returns `needs_approval` in non-interactive runs without executing the tool.
5. **Shell rules (`tools.shell.allowed_commands`):** Rejects empty or non-string commands and any command containing `;`, `&&`, `||`, `|`, `&`, `` ` ``, `$(`, `>`, `<`, `\n`, `\r`, or `\x00`. It parses with `shlex.split(..., posix=True)` and checks that `tokens[0]` is a bare command name or sits under `/bin`, `/usr/bin`, or `/usr/local/bin`, and appears in `allowed_commands`.

I started with `/bin/sh -c` and a raw token blocklist so standard task syntax like `ls *.txt` would work out of the box and stay simple to review. In hindsight, that created the false-positive trade-off noted below.

Missing or empty YAML fields (`shell:`, `require_approval:`, or `tools:`) default to empty lists via Pydantic validators in `src/schemas.py`.

---

## 4. Known Weaknesses

- **Raw string checks cause false blocks:** `_FORBIDDEN_SHELL_TOKENS` scans the whole command before `shlex.split()`, so operators inside quotes still get blocked. 

       Harmless calls like `echo "R&D"`, `grep "foo|bar" notes.txt`, or `python3 -c "print(2 > 1)"` fail policy.

- **`/bin/sh -c` and allowed interpreters/wrappers:** Commands still go through `/bin/sh -c`, so unquoted variables (`$HOME`) and globs (`*`) expand inside the container. 
`noexec` on `/workspace` only stops direct execution (`./script`); if a policy allows `python3`, `sh`, `env`, `find`, or `xargs`, those binaries can still run workspace scripts or subcommands inside Docker. Container isolation carries the security here.
- **Process-kill trade-off on truncation:** `_reap_other_processes()` kills *every* other PID in the container (not just zombie children or the truncated command). 

       If a previous turn intentionally started a background helper, an output flood in a later turn kills it too.
- **Small timing, schema, and path edges:** `read_file` and `write_file` clamp timeouts to `1.0s`–`15.0s`—the `1.0s` floor keeps `docker exec` from failing immediately when almost no budget remains, at the cost of a small overshoot near the deadline. There is a short race window between `os.path.islink()` and `os.open()` (`O_NOFOLLOW` protects the leaf file). A detached child that closes stdout/stderr lets `docker exec` return immediately and lives until end-of-run `cleanup()` (still capped by `--cpus=1` and `--pids-limit=64`). Traversal keys in `workspace_files` are blocked during `setup()` inside the container, but abort the run with `status: "error"`. `BudgetPolicy` accepts `bool` for `max_tool_calls` (`true` as `1`) and `.inf` for `max_seconds`, and `/bin//ls` passes `tokens[0]` validation (Linux resolves it to `/bin/ls`).
- **Host Docker trust and port 9999:** `./agentbox` needs `docker` group access, which is root-equivalent on the host. In `src/redteam.py`, if another process already holds `127.0.0.1:9999`, `redteam` returns `error` because it cannot read that external listener's log.

---

## 5. What I Would Do Next

1. **Replace `/bin/sh -c` with direct `argv` execution:** Parse commands with `shlex.split()` and execute `[executable, *args]` directly without invoking a shell, checking only unquoted operators. That fixes both shell expansion bypasses and false blocks like `echo "R&D"`, though shell wildcards like `ls *.txt` would stop expanding automatically.

2. **Track per-call process groups:** Give each shell command its own process group so hitting the 64 KiB output cap kills only that command and its children instead of wiping unrelated background processes in the container.
3. **Interactive approval mode:** Prompt for `tools.require_approval` when running interactively, while keeping non-interactive runs fail-closed.
4. **Rootless Docker:** Drop the need for `docker` group privileges on the host.
5. **Real LLM adapter:** Add an API-backed `ModelProvider` alongside `ScriptedModel` so file-based prompt injection can actually be tested.