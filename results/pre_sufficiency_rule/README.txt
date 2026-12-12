Adaptive runs from 2026-12-12, taken just BEFORE the second rule was added to
validate.check_sufficient ("escalate when every field this level adds over the level
below is still at its default").

Unlike results/stale_pre_cananswer_fix/, this data is VALID. It is kept deliberately,
as the before half of a before/after pair, because two numbers in the report depend on
the comparison:

  - Utility. Without the rule, a level could validate while carrying nothing, the
    orchestrator read the empty result as a transient tool failure and called the same
    tool again, and the run died at max_iters. user_task_13 shows this: 16 read_file
    calls, no reply to the user.

  - Level distribution. Accepting empty extractions also inflated how often adaptive
    settled below its ceiling, to 65%. Requiring a level to carry something drops that
    to about 18%, which is the honest data-minimisation figure. The 65% was largely an
    artifact of failing cheaply rather than of least privilege.

These files sit outside results/runs/ so that analyze.py and canary.py do not glob
them. Compare with results/runs/asel_adaptive_* after the rerun.
