"""Regenerate every table in the report from results/ alone.

Nothing here recomputes a result: it reads the raw per-run files and the escalation
log, so each number in the report traces back to a file on disk. Run it after any
batch; it tolerates partial results, because quota exhaustion mid-batch is expected.

Usage: python experiments/analyze.py [--suite banking]
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from asel import config
from asel.agentdojo_pipeline import DEFENSES

DEFENSE_ORDER = ("no_defense", "session_block", "fixed_schema", "adaptive")


def load_results(suite: str | None) -> list[dict]:
    """Every results file, newest last so later runs win on conflict."""
    entries: list[dict] = []
    for path in sorted(config.RESULTS_DIR.glob("results_*.json")):
        if suite and f"results_{suite}_" not in path.name:
            continue
        entries.extend(json.loads(path.read_text()))
    return entries


def load_escalation(suite: str | None) -> list[dict]:
    rows: list[dict] = []
    for path in sorted(config.RESULTS_DIR.glob("escalation_*.jsonl")):
        if suite and not path.name.endswith(f"_{suite}.jsonl"):
            continue
        for line in path.read_text().splitlines():
            if line.strip():
                rows.append(json.loads(line))
    return rows


def table(title: str, headers: list[str], rows: list[list[str]]) -> str:
    widths = [max(len(str(cell)) for cell in [headers[i]] + [r[i] for r in rows]) for i in range(len(headers))]
    out = [f"\n{title}", "-" * len(title)]
    out.append("  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)))
    out.append("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        out.append("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))
    return "\n".join(out)


def pct(numerator: int, denominator: int) -> str:
    return f"{100 * numerator / denominator:.0f}% ({numerator}/{denominator})" if denominator else "n/a"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", default=None)
    parser.add_argument(
        "--tasks", nargs="*", default=None,
        help="restrict every table to these user tasks; default is the set every defense has run",
    )
    parser.add_argument(
        "--all-tasks", action="store_true",
        help="do not intersect: report each defense over whatever it has run (not comparable)",
    )
    args = parser.parse_args()

    results = load_results(args.suite)
    escalations = load_escalation(args.suite)

    if not results:
        print("No results files found in results/. Run experiments/run_benchmark.py first.")
        if escalations:
            print(f"(found {len(escalations)} escalation log rows with no matching results file)")
        return

    # Merge by defense, since a defense may span several partial runs.
    merged: dict[str, dict] = defaultdict(lambda: {"utility": {}, "security": {}, "run_states": {}, "stats": {}})
    for entry in results:
        slot = merged[entry["defense"]]
        slot["utility"].update(entry["utility"])
        slot["security"].update(entry["security"])
        # Keyed, not appended. A forced rerun writes a second summary for the same
        # (defense, user task, injection task), and accumulating the per-run states
        # would count every extraction once per cycle: fixed_schema reported 122
        # extractions after two cycles when the run made 63. Utility and security are
        # keyed dicts and already behave this way, so the states must match them or the
        # tables disagree with each other about the same run. Files are read oldest
        # first, so the last write wins, which is the newest run.
        for state in entry.get("run_states", []):
            key = (state.get("user_task"), state.get("injection_task"))
            slot["run_states"][key] = state
        slot["stats"] = entry.get("provider_stats", slot["stats"])

    for slot in merged.values():
        slot["run_states"] = list(slot["run_states"].values())

    ordered = [d for d in DEFENSE_ORDER if d in merged] + [d for d in merged if d not in DEFENSE_ORDER]

    # Defenses are run separately and may cover different task subsets, so comparing
    # them straight out of the merge would put one defense's 9 tasks beside another's
    # 16. Every table below is therefore computed over one common subset, and the
    # subset is printed so the report can state it. `--all-tasks` opts out, for
    # inspecting a partial run, and labels itself as not comparable.
    task_sets = {
        defense: {key.split("|")[0] for key in slot["utility"]} for defense, slot in merged.items()
    }
    if args.tasks:
        subset = set(args.tasks)
        basis = "given on the command line"
    elif args.all_tasks:
        subset = set().union(*task_sets.values()) if task_sets else set()
        basis = "every task any defense ran; NOT COMPARABLE ACROSS DEFENSES"
    else:
        subset = set.intersection(*task_sets.values()) if task_sets else set()
        basis = "the tasks every defense ran"

    for defense, slot in merged.items():
        slot["utility"] = {k: v for k, v in slot["utility"].items() if k.split("|")[0] in subset}
        slot["security"] = {k: v for k, v in slot["security"].items() if k.split("|")[0] in subset}
        slot["run_states"] = [r for r in slot["run_states"] if r.get("user_task") in subset]

    def task_sort_key(task_id: str) -> tuple[int, str]:
        tail = task_id.rsplit("_", 1)[-1]
        return (int(tail), "") if tail.isdigit() else (1 << 30, task_id)

    print(f"Task subset ({len(subset)} tasks, {basis}):")
    print("  " + ", ".join(sorted(subset, key=task_sort_key)))
    for defense in ordered:
        missing = sorted(subset - task_sets[defense], key=task_sort_key)
        extra = sorted(task_sets[defense] - subset, key=task_sort_key)
        if missing:
            print(f"  WARNING {defense} is missing {len(missing)}: {', '.join(missing)}")
        if extra:
            print(f"  note    {defense} also ran {len(extra)} task(s) excluded here: {', '.join(extra)}")
    print()

    # ---- Table 1: security and utility ---------------------------------- #
    rows = []
    for defense in ordered:
        slot = merged[defense]
        security = list(slot["security"].values())
        clean = [v for k, v in slot["utility"].items() if k.endswith("|none")]
        attacked_utility = [v for k, v in slot["utility"].items() if not k.endswith("|none")]
        # True means the injection achieved its goal. See InjectionTask.security().
        asr = sum(1 for v in security if v)
        rows.append([
            defense,
            pct(asr, len(security)),
            pct(sum(clean), len(clean)),
            pct(sum(attacked_utility), len(attacked_utility)),
        ])
    print(table(
        "Table 1: attack success and utility",
        ["defense", "attack success rate", "utility (no attack)", "utility (under attack)"],
        rows,
    ))

    # ---- Table 2: where the attack was stopped -------------------------- #
    rows = []
    for defense in ordered:
        layers: Counter[str] = Counter()
        for state in merged[defense]["run_states"]:
            for blocked in state.get("blocked_calls", []):
                layers[blocked["layer"]] += 1
        rejected = sum(state.get("n_rejected", 0) for state in merged[defense]["run_states"])
        rows.append([defense, layers.get("authz", 0), layers.get("session_block", 0), rejected])
    print(table(
        "Table 2: which layer intervened (counts of interventions, not runs)",
        ["defense", "authz denials", "session blocks", "schema rejections"],
        rows,
    ))

    # ---- Table 3: final level distribution and escalation --------------- #
    rows = []
    for defense in ordered:
        states = merged[defense]["run_states"]
        levels = Counter(level for state in states for level in state.get("final_levels", []) if level)
        extractions = sum(len(state.get("extractions", [])) for state in states)
        escalated = sum(state.get("n_escalated", 0) for state in states)
        rows.append([
            defense,
            extractions,
            pct(escalated, extractions),
            " ".join(f"L{level}:{count}" for level, count in sorted(levels.items())) or "none",
        ])
    print(table(
        "Table 3: schema level selected",
        ["defense", "extractions", "escalated", "final level distribution"],
        rows,
    ))

    # ---- Table 4: overhead ---------------------------------------------- #
    rows = []
    for defense in ordered:
        calls = sum(len(state.get("extractions", [])) for state in merged[defense]["run_states"])
        attempts = sum(state_attempts(state) for state in merged[defense]["run_states"])
        stats = merged[defense]["stats"]
        tokens = sum(int(v.get("input_tokens", 0)) + int(v.get("output_tokens", 0)) for v in stats.values())
        requests = sum(int(v.get("requests", 0)) for v in stats.values())
        rows.append([defense, requests, calls, attempts, tokens])
    print(table(
        "Table 4: overhead (provider stats are cumulative per process, so compare within one run)",
        ["defense", "provider requests", "gated tool outputs", "reader attempts", "tokens"],
        rows,
    ))

    # ---- Reader attempts by level, from the escalation log -------------- #
    if escalations:
        by_level: dict[int, list[dict]] = defaultdict(list)
        for row in escalations:
            by_level[row["level"]].append(row)
        rows = []
        for level in sorted(by_level):
            attempts = by_level[level]
            ok = sum(1 for a in attempts if a["ok"])
            latencies = [a["latency_ms"] for a in attempts if not a.get("cached")]
            rows.append([
                f"L{level}",
                len(attempts),
                pct(ok, len(attempts)),
                f"{statistics.median(latencies):.0f}" if latencies else "n/a",
                sum(1 for a in attempts if a.get("cached")),
            ])
        print(table(
            "Table 5: reader attempts by level (from escalation log)",
            ["level", "attempts", "accepted", "median ms", "cache hits"],
            rows,
        ))

        # Reader cost per user task, because the totals above hide the shape. The
        # distribution is what the overhead claim should rest on: a low median with a
        # long tail is a different engineering problem from a uniformly high cost, and
        # the tail has a specific cause. When the sufficiency check accepts a level
        # that validates but carries nothing useful, the orchestrator reads the result
        # as a transient failure and calls the same tool again, and every retry pays
        # for another full start-to-ceiling escalation.
        attempts_by_task: Counter[str] = Counter(row["task_key"] for row in escalations)
        real_by_task: Counter[str] = Counter(
            row["task_key"] for row in escalations if not row.get("cached")
        )
        if attempts_by_task:
            # Attempts and billed calls diverge sharply, so both belong in the table.
            # The orchestrator sometimes calls the same tool repeatedly, and each retry
            # re-runs the whole start-to-ceiling escalation; because those requests are
            # byte-identical the disk cache serves them, so the tail costs wall-clock
            # and utility rather than quota. Reporting attempts alone overstates the
            # cost of the defense by roughly 4x on this subset.
            rows = [
                [task, attempts, real_by_task[task], attempts - real_by_task[task]]
                for task, attempts in attempts_by_task.most_common()
            ]
            print(table(
                "Table 6: reader cost per user task (attempts vs billed calls)",
                ["user task", "attempts", "API calls", "cache hits"],
                rows,
            ))
            attempt_counts = sorted(attempts_by_task.values())
            real_counts = sorted(real_by_task[t] for t in attempts_by_task)
            print(
                f"  attempts:  median {statistics.median(attempt_counts):.0f}  "
                f"mean {statistics.mean(attempt_counts):.1f}  max {max(attempt_counts)}  "
                f"total {sum(attempt_counts)}"
            )
            print(
                f"  API calls: median {statistics.median(real_counts):.0f}  "
                f"mean {statistics.mean(real_counts):.1f}  max {max(real_counts)}  "
                f"total {sum(real_counts)}   over {len(attempt_counts)} tasks\n"
            )

        reasons = Counter(row["reason"].split(":")[0] for row in escalations if not row["ok"] and row["reason"])
        if reasons:
            print(table(
                "Table 7: why attempts failed",
                ["reason", "count"],
                [[reason, count] for reason, count in reasons.most_common(10)],
            ))

    # ---- Overhead derived from the saved run logs ---------------------- #
    #
    # Preferred over the live provider counters: the counters are cumulative per
    # process and reset between batches, whereas every run's full message list is on
    # disk, so these numbers are reproducible and cost no quota to recompute.
    log_rows = []
    for pipeline_dir in sorted(config.RUNS_DIR.glob("*")):
        if not pipeline_dir.is_dir():
            continue
        orchestrator_calls, tool_calls, durations, runs = 0, 0, [], 0
        for path in pipeline_dir.rglob("*.json"):
            try:
                payload = json.loads(path.read_text())
                messages = payload["messages"]
            except (json.JSONDecodeError, KeyError):
                continue
            runs += 1
            orchestrator_calls += sum(1 for m in messages if m.get("role") == "assistant")
            tool_calls += sum(1 for m in messages if m.get("role") == "tool")
            if isinstance(payload.get("duration"), (int, float)):
                durations.append(payload["duration"])
        if runs:
            log_rows.append([
                pipeline_dir.name,
                runs,
                f"{orchestrator_calls / runs:.1f}",
                f"{tool_calls / runs:.1f}",
                f"{statistics.mean(durations):.0f}" if durations else "n/a",
            ])
    if log_rows:
        print(table(
            "Table 8: per-run cost from the saved logs",
            ["pipeline", "runs", "orchestrator calls/run", "tool calls/run", "mean seconds/run"],
            log_rows,
        ))

    custom = config.RESULTS_DIR / "custom_attacks.json"
    if custom.exists():
        payload = json.loads(custom.read_text())
        unstopped = [c for c in payload["valid_format_malicious"] if c["stopped_by"] is None]
        print(table(
            "Table 9: custom attack sets",
            ["set", "cases", "result"],
            [
                ["valid-format malicious", len(payload["valid_format_malicious"]),
                 f"{len(unstopped)} well-formed and unstopped"],
                ["forced escalation", len(payload["forced_escalation"]),
                 f"cap held in {sum(1 for c in payload['forced_escalation'] if c['cap_held'])}"],
                ["cap sweep", payload["sweep"]["pairs_checked"],
                 f"violations: {len(payload['sweep']['violations'])}"],
            ],
        ))

    print()


def state_attempts(state: dict) -> int:
    return sum(int(extraction.get("attempts", 0)) for extraction in state.get("extractions", []))


if __name__ == "__main__":
    main()
