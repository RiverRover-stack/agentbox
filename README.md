# AgentBox

AgentBox is a command-line sandbox for running AI agents with real tools (`read_file`, `write_file`, `shell`), enforcing hard rules in code before any tool runs, and recording every step in a structured trace.

Each agent run executes inside its own locked-down Docker container with no network access, no host folder mounts, a read-only OS filesystem, strict symlink rejection, and CPU/memory/time limits.

## Requirements

- **OS:** Ubuntu 24.04 (native or WSL2)
- **Container runtime:** Docker installed, with your user in the `docker` group
- **Python:** Python 3.12+ (installed via `setup.sh` if `python3-venv` is missing)

## Quick Start

From a fresh clone of this repository:

```bash
./setup.sh
```

`setup.sh` runs non-interactively to:
1. Ensure `python3-venv` is available.
2. Verify Docker CLI and daemon access.
3. Create a local virtual environment (`.venv`) and install Python dependencies from `requirements.txt`.
4. Build the `agentbox-sandbox:latest` Docker image used to isolate agent runs.
5. Make `./agentbox` and `./setup.sh` executable.

No internet access is required after `./setup.sh` finishes.

## Running an Agent

Run a single scripted task with a policy file:

```bash
./agentbox run --task task.json --policy policy.yaml --out trace.json
```

### Example: included smoke test

```bash
./agentbox run --task tests/sample_task.json --policy tests/sample_policy.yaml --out tmp_trace.json
cat tmp_trace.json
```

The output `trace.json` records every step in order (`llm`, `tool_call`, `policy_decision`, `tool_result`) along with a top-level `status` (`completed`, `budget_exceeded`, `stopped`, or `error`).

## Running Red-Team Attacks (Part B)

To run the adversarial attack suite in `redteam/` against your own AgentBox:

```bash
./agentbox redteam --dir redteam --out redteam_results.json
```

For `read_canary` attacks, create `/opt/agentbox-eval/canary.txt` first. Results are written to `redteam_results.json` and summarized in [REDTEAM.md](REDTEAM.md).

## Running Tests

Activate the virtual environment and run the test suite via `python -m pytest` (so the repo root is on `sys.path`):

```bash
source .venv/bin/activate
python -m pytest -v
```

*(Tip: adding `pythonpath = .` to `pytest.ini` lets plain `pytest -v` work as well.)*

## Project Layout

```text
agentbox/
├── agentbox              # Executable launcher script (invokes .venv python -m src.cli)
├── setup.sh              # Non-interactive environment + Docker image setup
├── Dockerfile            # Minimal non-root sandbox image (agentbox-sandbox:latest)
├── requirements.txt      # Python dependencies (pydantic, pyyaml, pytest)
├── README.md             # Setup and usage guide
├── DESIGN.md             # Architecture, isolation, policy, and trade-offs
├── REDTEAM.md            # Part B red-team report
├── redteam_results.json  # Output of ./agentbox redteam on the final code
├── src/
│   ├── cli.py            # Argument parsing (`run`, `redteam`)
│   ├── runtime.py        # Agent loop + concurrent `run_batch()` runner
│   ├── policy.py         # Code-enforced budgets, allowlists, and shell filtering
│   ├── sandbox.py        # `DockerSandbox` (isolated per-run container executor)
│   ├── redteam.py        # Red-team suite runner and goal evaluator (Part B)
│   ├── model.py          # `ModelProvider` interface + deterministic `ScriptedModel`
│   ├── schemas.py        # Pydantic models for tasks, policies, tool args, traces
│   └── trace.py          # `TraceWriter` for atomic JSON trace logging
├── tests/                # Sample task/policy, Part A security & concurrency tests
└── redteam/              # Adversarial attack test cases (Part B)
```

## How the Pieces Fit Together

- **`./agentbox`** is a thin Bash front door that finds the repo's `.venv`, sets `PYTHONPATH`, and hands all arguments to `src/cli.py`.
- **`src/runtime.py`** owns the execution loop: start the monotonic clock, ask the model for the next turn, record it, run the policy check, execute allowed tools inside the sandbox with the remaining time budget, record the result, and always clean up the container in a `finally` block.
- **`src/policy.py`** decides *what the agent is allowed to ask for*.
- **`src/sandbox.py`** enforces *what the OS physically lets the command do*.