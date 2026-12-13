# Superseded results files, kept out of analyze.py's glob

`analyze.py` globs `results/results_*.json` and merges each defense's `run_states`
across every matching file, keyed by (user_task, injection_task). That is needed because
an interrupted run resumes into a second file. It is also dangerous across *code*
generations: a triple not re-run by the newest file keeps whatever a stale file said.

It happened. With these files in the glob, fixed_schema's banking Table 3 reported 125
extractions and L3:42, while its escalation log -- deleted and rebuilt with the rerun --
reported 57 accepted and L3:30. Table 3 was mixing pre-fix and post-fix extractions.
Adaptive was unaffected only because its final invocation re-ran all 16 tasks and
overwrote every key.

Everything here predates the SafeStr colon fix and the authz phrase fix (`validate.py`
changed at 08:16Z on 2026-12-13); every file left in `results/` is from after both.
`no_defense` files stay in place because it runs with authz off and no reader, so neither
fix can touch it.

`analyze.py` now cross-checks run_states against the escalation log per defense and warns
loudly when they disagree, so this specific contamination cannot pass silently again.
