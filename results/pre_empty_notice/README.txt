Adaptive and fixed_schema runs from 2026-12-12, with the check_sufficient "bought
nothing" rule in place but BEFORE SchemaGate learned to short-circuit empty tool
output.

Valid data, kept as the middle generation of three, because it is the evidence for one
specific claim: a rejection notice that does not distinguish "no content" from "blocked
at the ceiling" causes the orchestrator to retry. On banking:user_task_11 it guessed 13
different filenames in a row and died at max_iters, because read_file on a path that
does not exist returns nothing, the reader cannot answer, and the gate answered with the
ceiling-rejection text.

Generations, oldest first:
  results/stale_pre_cananswer_fix/  INVALID, do not use (contradictory can_answer spec)
  results/pre_sufficiency_rule/     valid; before "a level must buy something"
  results/pre_empty_notice/         valid; before empty tool output short-circuits
  results/runs/                     current
