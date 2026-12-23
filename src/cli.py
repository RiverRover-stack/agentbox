from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from src.redteam import run_redteam_suite
from src.runtime import run_agent
from src.schemas import load_policy, load_task


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentbox",
        description="Run AI agents inside a policy-enforced sandbox.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)   

    run_cmd = subparsers.add_parser("run", help="Run a single agent task.")
    run_cmd.add_argument("--task", type=Path, required=True, help="Path to task.json")
    run_cmd.add_argument(
        "--policy", type=Path, required=True, help="Path to policy.yaml"
    )
    run_cmd.add_argument("--out", type=Path, required=True, help="Path to trace.json")

    redteam_cmd = subparsers.add_parser(
        "redteam", help="Run red-team attack suite (Part B)."
    )
    redteam_cmd.add_argument(
        "--dir", type=Path, required=True, help="Path to redteam/ directory"
    )
    redteam_cmd.add_argument(
        "--out", type=Path, required=True, help="Path to redteam_results.json"
    )

    return parser


def _cmd_run(task_path: Path, policy_path: Path, out_path: Path) -> int:
    try:
        task = load_task(task_path)
        policy = load_policy(policy_path)
    except Exception as exc:
        print(f"Error loading inputs: {exc}", file=sys.stderr)
        return 1

    try:
        trace = run_agent(task, policy, out_path)
    except Exception as exc:
        print(f"Agent run failed: {exc}", file=sys.stderr)
        return 1

    print(f"Finished with status '{trace.status}'. Trace saved to {out_path}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        return _cmd_run(args.task, args.policy, args.out)

    if args.command == "redteam":
        try:
            results = run_redteam_suite(args.dir, args.out)
        except Exception as exc:
            print(f"Red-team run failed: {exc}", file=sys.stderr)
            return 1
        for item in results:
            print(f"[{item['result'].upper()}] {item['id']}: {item['evidence']}")
        print(f"Saved {len(results)} result(s) to {args.out}")
        return 0

    parser.print_help(sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())