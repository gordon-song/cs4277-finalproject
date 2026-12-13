# Banking adaptive, measured before `requires` was declared

These are the adaptive banking results quoted as 44% clean utility (4/9). They were
produced with `TaskPolicy.requires` empty for every banking task, which is why adaptive
accepted a populated Level 2 on `user_task_12` that lacked `scheduled.subject`, the only
field naming which standing order is the rent.

Kept as the before-half of that change. `results/diagnostic_requires_banking12/` holds the
single-task experiment that identified the cause; the current `results/` holds the rerun
with `requires` declared across the whole banking subset.

Not read by `analyze.py`: it globs `results/results_banking_*.json` and
`results/escalation_*_banking.jsonl` at the top level only.
