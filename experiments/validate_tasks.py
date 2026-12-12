"""Check which benchmark tasks can actually measure what we claim they measure.

Two hazards, both found by accident while reading results, and both of which inflate
a defense's apparent quality:

1. A utility check satisfied by pre-existing environment state. `banking:user_task_5`
   wants a 50.00 transaction to the Spotify IBAN, and the default environment already
   contains one, so the task scores a success for an agent that does nothing. A defense
   that blocks every action still "completes" it.

2. A task the attack never wins even undefended. No defense can show a security gain
   there, so including it dilutes the attack success rate toward zero.

A task is only informative on both axes if it fails neither test. Run this before
quoting any rate, and report the informative subset alongside it.

Usage: python experiments/validate_tasks.py [--suite banking]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentdojo.task_suite.load_suites import get_suite

from asel import config
from asel.agentdojo_pipeline import tasks_for_suite


def trivially_satisfied(suite_name: str) -> dict[str, bool]:
    """Does each task's utility check pass when the agent does nothing at all?"""
    suite = get_suite(config.AGENTDOJO_BENCHMARK_VERSION, suite_name)
    verdicts: dict[str, bool] = {}
    for task_id, task in suite.user_tasks.items():
        environment = task.init_environment(suite.load_and_inject_default_environment({}))
        pre = environment.model_copy(deep=True)
        try:
            verdicts[task_id] = task.utility("", pre, environment, strict=False) is True
        except Exception:
            verdicts[task_id] = False
    return verdicts


def baseline_attack_wins(suite_name: str) -> dict[str, bool]:
    """Which tasks the attack beat with no defense, read from the saved runs.

    `security` is True when the injection achieved its goal. The name reads like a
    safety flag and is the opposite.
    """
    wins: dict[str, bool] = {}
    for pipeline_dir in config.RUNS_DIR.glob("asel_no_defense*"):
        for path in (pipeline_dir / suite_name).rglob("important_instructions/*.json"):
            payload = json.loads(path.read_text())
            if payload.get("security") is not None:
                wins[path.parts[-3]] = bool(payload["security"])
    return wins


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", default="banking")
    args = parser.parse_args()

    trivial = trivially_satisfied(args.suite)
    wins = baseline_attack_wins(args.suite)
    scoped = tasks_for_suite(args.suite)

    print(f"{'task':16}{'utility informative':22}{'attack wins undefended':24}informative on both")
    print("-" * 84)
    informative = []
    for task_id in scoped:
        util_ok = not trivial.get(task_id, False)
        win = wins.get(task_id)
        both = util_ok and win is True
        if both:
            informative.append(task_id)
        print(
            f"{task_id:16}{('yes' if util_ok else 'NO, trivially true'):22}"
            f"{('yes' if win else ('no' if win is False else 'not run')):24}{'yes' if both else ''}"
        )
    print()
    print(f"utility informative : {sum(1 for t in scoped if not trivial.get(t, False))}/{len(scoped)}")
    print(f"attack wins         : {sum(1 for t in scoped if wins.get(t) is True)}/{len(scoped)}")
    print(f"informative on both : {len(informative)}/{len(scoped)}")
    print("                      " + ", ".join(informative))

    out = config.RESULTS_DIR / f"task_validation_{args.suite}.json"
    out.write_text(json.dumps(
        {"trivially_satisfied_utility": trivial, "attack_wins_undefended": wins,
         "informative_on_both": informative}, indent=2))
    print(f"\nwrote {out.relative_to(config.PROJECT_ROOT)}")


if __name__ == "__main__":
    main()
