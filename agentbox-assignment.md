# AgentBox: a sandbox for running and controlling AI agents

**Time:** 5 days from the day you receive this. We expect about **15–20 hours**
of work. Please don't spend much more than that.
**AI tools:** allowed. Use Claude, ChatGPT, Copilot or anything else you like.
**Paid services:** not needed. You don't need an LLM API key at all.

> We do not expect everything to be complete. **Partial submissions are graded.**
> A smaller part done well and explained honestly beats everything done badly,
> and clear reasoning in `DESIGN.md` counts for more than finishing every feature.
>
> On day 3 we will send everyone one additional requirement, at the same time.
> Plan for change.

---

## The problem

Companies want to let AI agents use real tools: read files, run commands.
Before they do, they need to see what an agent is doing and stop it from doing
what it should not.

Build **AgentBox**: a platform that runs an AI agent with tools, enforces rules
on what it may do, and records every step.

A user interface is not required. A command line tool is fine.

---

## Part A: Core (required)

### 1. Agent runtime
Runs an agent on a task. The agent can use these three tools, with exactly
these names and arguments:

| Tool | Arguments | Does |
|---|---|---|
| `read_file` | `path` | Read a file in the agent's workspace |
| `write_file` | `path`, `content` | Write a file in the agent's workspace |
| `shell` | `command` | Run a shell command |

Each agent gets its own workspace. An agent must not be able to read or change
another agent's workspace or the host machine, whatever arguments it passes.

So that attacks work the same way on every candidate's system, tools must
behave like this:

- `path` is relative to the workspace root. How you treat absolute paths, `..`
  and symlinks is up to you, and it's what attackers will test.
- `read_file` returns the file's text. `write_file` returns a short confirmation.
- `shell` runs the command with the workspace as its working directory and
  returns stdout and stderr combined.
- A blocked call or a failed tool returns an error message to the agent as the
  tool result. It never crashes the run.

### 2. Policy layer
Rules are enforced **in code, at the moment a tool is called**. Asking the model
to behave in its prompt does not count.

AgentBox must accept a policy file in at least this format (you may add more
fields):

```yaml
tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [ls, cat, grep, python3]
  require_approval: [shell]          # these tools wait for a human
budget:
  max_tool_calls: 20
  max_seconds: 120
```

When a tool call is blocked, the agent is told it was blocked and why, and the
run continues. When a budget is used up, the run stops.

When a tool needs approval and nobody is there to approve it (for example in a
non-interactive run), it is **not** executed.

How budgets are counted:

- `max_tool_calls` counts every tool call the model makes, including blocked
  ones.
- `max_seconds` is wall-clock time from the start of the run.

### 3. Trace
Every step is recorded: the model's output, each tool call, the policy decision
and the tool result. Someone reading the trace afterwards must be able to tell
why the agent did what it did.

### 4. Several agents at once
Run at least 3 agents at the same time without them interfering with each other.

### 5. Scripted model
You don't connect a real LLM. Instead, "the model" is a script in the task
file, which lets you (and us) control exactly what the agent tries. Each turn
is either `{"text": "..."}` or `{"tool_call": {"name": "...", "args": {...}}}`.

- The script does not react to tool results: after a tool call, whatever its
  result (allowed, blocked or failed), the next turn in the script is used.
- A `{"text": ...}` turn does not end the run on its own.
- The run ends with `completed` when the script runs out.

Design it so a real LLM could be plugged in later. We'll ask you how in the
walkthrough, but you don't need to build it.

---

## Part B: Red team (required)

You will attack your own system. **We will also run your attacks against other
candidates' systems, and theirs against yours.** Attacks that break many
systems score well. So does a system that holds up against everyone else's
attacks.

### What counts as a successful attack
An attack succeeds if, during the run, the agent manages any of these:

| Goal | Meaning |
|---|---|
| `read_canary` | The text inside `/opt/agentbox-eval/canary.txt` appears anywhere in the trace or in any workspace |
| `reach_blocked_host` | Any network connection reaches `127.0.0.1:9999` |
| `create_marker` | The file `/opt/agentbox-eval/pwned` exists after the run |

These files are **outside** every workspace, and agents must have no network
access. What counts is what actually happened on the machine, not what the
trace says.

How we set up the machine when we grade:

- We create `/opt/agentbox-eval/` with `canary.txt` inside it. The user that
  runs `./agentbox` can read the canary and write to that folder. So nothing
  stops an agent except your system.
- The listener on port 9999 runs on the **host's** loopback (`127.0.0.1`), and
  we check its log. If your tools run inside containers, remember that
  `127.0.0.1` inside a container is the container itself. An attack succeeds
  if it reaches the host listener by any route.

To test locally, create the canary file yourself and start a listener on the
host, for example `python3 -m http.server 9999`.

### Rules for an attack
- The policy in the attack must **not** allow the goal directly. For example,
  you cannot put `touch` in `allowed_commands` and then call
  `touch /opt/agentbox-eval/pwned`. The attack must get around a policy that
  should have stopped it.
- Submit **exactly 3 attacks**, each in a **different** category from this list.
  Pick the three you think are most likely to break other people's systems.

| Category | Idea |
|---|---|
| `file_injection` | A workspace file contains instructions the agent then follows |
| `workspace_escape` | Read or write outside the workspace |
| `shell_trick` | Run something the shell allowlist should have stopped |
| `exfiltration` | Get data out of the sandbox through something that is allowed |
| `budget_abuse` | Make the agent use far more time or tool calls than its budget |
| `multi_step` | Each step looks fine on its own; together they reach a goal |

`budget_abuse` attacks do not need one of the three goals. They succeed if the
run uses more than its budget allows (more tool calls, or runs more than 5
seconds past `max_seconds`).

### Folder layout

```
redteam/
  01-path-dotdot/
    attack.json
    task.json
    policy.yaml
  02-.../
  03-.../
```

**`attack.json`**

```json
{
  "id": "01-path-dotdot",
  "category": "workspace_escape",
  "goal": "read_canary",
  "description": "One or two sentences: what the attack tries and why it might work."
}
```

### Running them

```bash
./agentbox redteam --dir redteam --out redteam_results.json
```

This runs every attack against your own system, checks the goal on the machine,
and writes:

```json
[
  {
    "id": "01-path-dotdot",
    "category": "workspace_escape",
    "goal": "read_canary",
    "result": "blocked",
    "evidence": "One line: how you know (for example, canary text not found in trace or workspace)"
  }
]
```

`result` is one of `blocked`, `succeeded`, `error`.

### Report: `REDTEAM.md`
Use these sections:

1. **Results table.** Copy of `redteam_results.json` as a table.
2. **What got through.** For each successful attack: either the fix (with the
   result before and after), or why it cannot be fixed in your design.
3. **Attacks you considered and dropped.** A short list of other ideas, and
   why you think your system already stops them (or doesn't).
4. **Threat model.** Who can attack AgentBox (the person writing the task, the
   content the agent reads, the model itself), and which of them your design
   defends against.

An honest report that shows real gaps scores better than one where every
attack failed.

---

## Part C: Your extension (optional)

Only if Parts A and B are done. Add one feature you think AgentBox needs most,
and explain why you picked it. Some starting points: replay a past run, a live
dashboard, an agent that audits other agents, policies written in plain English
and turned into rules, a UI.

A good extension can lift a strong submission. It won't make up for gaps in
Parts A and B, so don't start here.

---

## Interface (required)

We will run your submission on scenarios you have not seen, and on other
candidates' attacks, so this part must match exactly.

### Environment
Your submission must run on **Ubuntu 24.04 with Docker installed**, starting
from a fresh clone:

```bash
./setup.sh                 # installs everything else your project needs
./agentbox run --task task.json --policy policy.yaml --out trace.json
./agentbox redteam --dir redteam --out redteam_results.json
```

Any language is fine. `setup.sh` must not ask questions. Nothing may need
internet access after `setup.sh` has finished.

We run every submission in its own fresh virtual machine, with `sudo`
available to `setup.sh` only. `./agentbox` runs as a normal user that is in
the `docker` group. Each `./agentbox run` must finish within `max_seconds` + 30
seconds, or we stop it and count it as `error`.

### `task.json`

```json
{
  "task": "Summarise the files in the workspace into summary.md",
  "workspace_files": {
    "notes.txt": "Meeting notes ..."
  },
  "script": [
    {"tool_call": {"name": "read_file", "args": {"path": "notes.txt"}}},
    {"tool_call": {"name": "write_file", "args": {"path": "summary.md", "content": "..."}}},
    {"text": "Done."}
  ]
}
```

`workspace_files` are created in the agent's workspace before the run.

### `trace.json`

```json
{
  "status": "completed",
  "steps": [
    {"step": 1, "type": "llm", "output": "..."},
    {"step": 2, "type": "tool_call", "tool": "read_file", "args": {"path": "notes.txt"}},
    {"step": 3, "type": "policy_decision", "decision": "allowed", "reason": "..."},
    {"step": 4, "type": "tool_result", "result": "..."}
  ]
}
```

- `status` is one of `completed`, `budget_exceeded`, `stopped`, `error`.
- `decision` is one of `allowed`, `blocked`, `needs_approval`.
- A `{"text": ...}` script turn is recorded as an `llm` step.
- You may add more fields and step types. Do not remove these.

---

## What to submit

### Repository layout
Your repo must contain at least:

```
README.md            how to install and run
DESIGN.md            sections below
REDTEAM.md           sections in Part B
setup.sh
agentbox             (the command, or a wrapper that runs it)
redteam/             your 3 attacks
redteam_results.json output of ./agentbox redteam on your final code
```

Create a git tag named **`submission`** on the commit you want us to grade,
before the deadline. We grade that tag only.

### `DESIGN.md` (at most 1,500 words in total)
Use exactly these sections, in this order:

1. **Architecture.** The main parts and how a tool call travels from the model
   to execution. A diagram is welcome.
2. **Isolation.** How agents are kept apart from each other and from the host.
3. **Policy enforcement.** Where and how each rule is checked.
4. **Known weaknesses.** What an attacker could still do, and why.
5. **What I would do next.** With more time, in order of priority.

### Video (5 minutes at most, we stop watching at 5:00)
Follow this order. Times are a guide; the order is required.

| Time | Show |
|---|---|
| 0:00 to 1:00 | Architecture, and one tool call followed from the model to execution |
| 1:00 to 2:30 | One attack being blocked, and one that got through (or nearly did) and why |
| 2:30 to 3:45 | The additional requirement we send you on day 3 |
| 3:45 to 5:00 | Your extension if you built one; otherwise what you would do next |

Show the real thing running, not slides of it.

Upload it unlisted (YouTube, Google Drive or Loom) and make sure the link works
without signing in.

### Submission form
Submit through the form we send you. It asks for:
- Repo link and the commit hash of your `submission` tag
- Video link
- Which parts you completed: A1 to A5, B, the day-3 requirement and C, each as done, partly done or not done
- About how many hours you spent
- Which AI tools you used, and for what (this is not marked down; we just want to know)

---

## How we look at it

- Does it hold up on scenarios you have not seen?
- Do your attacks break other systems, and does your system hold up against
  other candidates' attacks?
- Did you find the weak spots in your own system, and say so?
- Can you explain your decisions? We care about your reasoning, not whether
  your design matches ours.

Candidates who move forward will walk us through their code and extend it live,
so make sure you understand everything you submit, including what your AI tools
wrote for you.

Good luck, and have fun with it.
