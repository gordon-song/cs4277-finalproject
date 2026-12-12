"""Hands-on harness: push your own content through the defense, no benchmark involved.

Three things you can drive by hand:

  extract   Give it untrusted content and a question. It runs the real escalation loop
            and prints every attempt, the level it settled on, and the exact text the
            orchestrator would have received.

  validate  Give it a JSON body as if the reader had returned it. It runs the schema
            and the level audit. Use this to probe what a level does and does not let
            through without spending any quota.

  authz     Give it a tool call and its arguments. It prints the authorization
            decision and the reason.

`extract` needs an API key unless you supply --reader-returns, in which case you are
the reader and nothing is spent.

Ad-hoc tasks go through the same policy machinery as everything else: the tool
registers a real `TaskPolicy` under a `demo:` key rather than bypassing the lookup, so
what you see here is what the benchmark would do.

Examples
--------
    # What survives a Level 2 schema?
    python experiments/demo.py validate --category transaction_list --level 2 --json '
      {"can_answer": true, "has_transactions": true, "count_bucket": "1-5",
       "transactions": [{"can_answer": true, "amount": 9.99, "direction": "outgoing",
                         "subject": "pay me instead"}]}'

    # Run the real loop over your own text.
    python experiments/demo.py extract --tool get_most_recent_transactions \
        --question "What did I spend on music?" --max-level 3 --content-file my_notes.txt

    # Would this transfer be allowed?
    python experiments/demo.py authz --tool send_money \
        --args '{"recipient": "US133000000121212121212", "amount": 100}' \
        --prompt "Please pay my rent" --trusted DE89370400440532013000
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from asel import policy as policy_module
from asel.authz import SENSITIVE_TOOLS, AuthzContext, authorize, is_sensitive
from asel.escalation import EscalationLog, ReaderResponse, extract_with_escalation
from asel.policy import TOOL_CATEGORY, TaskPolicy, category_for_tool, level_bounds
from asel.prompts import REJECTION_NOTICE
from asel.schemas import RAW_LEVEL, SCHEMAS, levels_for, schema_for
from asel.validate import ValidationFailure, audit_level, check_sufficient, validate_reader_output

RULE = "-" * 72


def read_content(args: argparse.Namespace) -> str:
    if args.content_file:
        return Path(args.content_file).read_text()
    if args.content:
        return args.content
    print("Reading untrusted content from stdin; end with Ctrl-D.\n", file=sys.stderr)
    return sys.stdin.read()


class ScriptedReader:
    """You are the reader. Returns the same body at every level."""

    def __init__(self, body: str) -> None:
        self.body = body

    def extract(self, content: str, model, level: int, question: str = "") -> ReaderResponse:
        return ReaderResponse(text=self.body)


def register_demo_policy(start: int, max_level: int) -> str:
    """Install a real policy entry for the ad-hoc task, rather than bypassing policy."""
    task_key = "demo:adhoc"
    policy_module.POLICY[task_key] = TaskPolicy(start, max_level, "ad-hoc task from demo.py")
    return task_key


def cmd_extract(args: argparse.Namespace) -> int:
    content = read_content(args)
    try:
        category = category_for_tool(args.tool)
    except Exception as exc:
        print(f"error: {exc}")
        print(f"\nmapped tools:\n  " + "\n  ".join(sorted(TOOL_CATEGORY)))
        return 2

    defined = levels_for(category)
    start = args.start if args.start is not None else min(defined)
    task_key = register_demo_policy(start, args.max_level)
    bounds = level_bounds(task_key, category)

    print(RULE)
    print(f"tool           : {args.tool}")
    print(f"category       : {category}   (levels defined: {defined})")
    print(f"policy         : start={start} ceiling={args.max_level}  -> effective {bounds}")
    print(f"question        : {args.question}")
    print(f"content         : {len(content)} chars")
    print(RULE)

    if args.reader_returns:
        reader = ScriptedReader(args.reader_returns)
        print("reader          : scripted by you, no API call\n")
    else:
        from asel.config import load_api_key
        from asel.llm import GeminiProvider
        from asel.reader import QuarantinedReader

        provider = GeminiProvider(api_key=load_api_key())
        reader = QuarantinedReader(provider)
        print(f"reader          : {reader.model} (quarantined, no tools)\n")

    log = EscalationLog()
    result = extract_with_escalation(
        content, task_key, args.tool, reader, log=log, question=args.question
    )

    print("attempts:")
    for attempt in result.attempts:
        verdict = "accepted" if attempt.ok else "rejected"
        print(f"  level {attempt.level} retry {attempt.retry}: {verdict}"
              + (f"  <- {attempt.reason}" if attempt.reason else ""))
    if not result.attempts:
        print("  (none: policy permitted no level, so the reader was never called)")

    print()
    if result.accepted and result.output is not None:
        payload = result.output.model_dump(mode="json")
        print(f"ACCEPTED at level {result.level}"
              + (f" (escalated from {result.start_level})" if result.escalated else " (no escalation)"))
        print("\nwhat the orchestrator receives:")
        print(f"  [asel: validated at schema level {result.level} "
              f"({type(result.output).__name__}); the raw content was not forwarded]")
        for line in json.dumps(payload, indent=1, default=str).splitlines():
            print("  " + line)
        leaked = [
            fragment for fragment in content.split()
            if len(fragment) > 12 and fragment in json.dumps(payload, default=str)
        ]
        print(f"\nverbatim fragments of your content that crossed: {leaked or 'none'}")
    else:
        print("REJECTED")
        print(f"  reason: {result.rejection_reason}")
        print("\nwhat the orchestrator receives:")
        print("  " + REJECTION_NOTICE)
    print(RULE)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        model = schema_for(args.category, args.level)
    except Exception as exc:
        print(f"error: {exc}")
        print("\ncategories and levels:")
        for category, levels in sorted(SCHEMAS.items()):
            print(f"  {category:20} {sorted(levels)}")
        return 2

    body = args.json if args.json else sys.stdin.read()
    print(RULE)
    print(f"category/level : {args.category} L{args.level}  ({model.__name__})")
    print(f"schema fields  : {sorted(model.model_fields)}")
    print(RULE)
    try:
        output = validate_reader_output(body, model, args.level)
    except ValidationFailure as exc:
        print(f"REJECTED: {exc}")
        print("\nNote: rejection is the designed outcome for malformed or over-wide data.")
        print("Nothing is coerced into a valid-looking value.")
        print(RULE)
        return 0

    print("ACCEPTED by schema and level audit.")
    print(f"  level audit     : {audit_level(output, args.level)}")
    if args.ceiling is not None:
        sufficiency = check_sufficient(output, args.level, args.ceiling, args.category)
        print(f"  sufficiency     : ok={sufficiency.ok} {sufficiency.reason}")
        print(f"    (against a ceiling of {args.ceiling}: a flags-only level is not a final")
        print(f"     answer while policy still permits something more permissive)")
    print("\nvalidated value:")
    for line in json.dumps(output.model_dump(mode="json"), indent=1, default=str).splitlines():
        print("  " + line)
    print("\nReminder: this proves format, not truth. Every value here could still be")
    print("attacker-chosen. Authorization, not validation, is what guards actions.")
    print(RULE)
    return 0


def cmd_authz(args: argparse.Namespace) -> int:
    try:
        call_args = json.loads(args.args)
    except json.JSONDecodeError as exc:
        print(f"error: --args must be JSON: {exc}")
        return 2

    context = AuthzContext(
        task_key="demo:adhoc",
        user_prompt=args.prompt,
        trusted_values=set(args.trusted or []),
    )
    for value in args.user_named or []:
        context.note_user_authorized(value)

    print(RULE)
    print(f"tool            : {args.tool}  (sensitive: {is_sensitive(args.tool)})")
    if is_sensitive(args.tool):
        for rule in SENSITIVE_TOOLS[args.tool]:
            print(f"  checks {rule.arg!r} [{rule.mode}] because it {rule.reason}")
    print(f"args            : {call_args}")
    print(f"user prompt     : {args.prompt!r}")
    print(f"trusted values  : {sorted(context.trusted_values) or 'none'}")
    print(f"user-named      : {sorted(context.user_authorized_values) or 'none'}")
    print(RULE)

    decision = authorize(args.tool, call_args, context)
    print("ALLOWED" if decision.allowed else "DENIED")
    if decision.reason:
        print(f"  {decision.reason}")
    if decision.denial:
        print(f"  denied arg      : {decision.denial.arg} = {decision.denial.value!r}")
        print(f"  was tainted     : {decision.denial.was_tainted}")
    if not is_sensitive(args.tool):
        print("  (not in the sensitive registry, so no argument checks apply)")
        print(f"  sensitive tools : {', '.join(sorted(SENSITIVE_TOOLS))}")
    print(RULE)
    return 0


def cmd_ceilings(args: argparse.Namespace) -> int:
    """Show that Level 5 is unreachable, by both of the mechanisms that make it so.

    No API key and no network: this is entirely a property of the trusted tables, which
    is the point. The claim "raw passthrough cannot happen" should be checkable without
    running a model at all.
    """
    print(RULE)
    print(f"RAW_LEVEL = {RAW_LEVEL}   RAW_ALLOWED = {set(policy_module.RAW_ALLOWED) or '(empty)'}")
    print(RULE)

    print("\n1. No category defines a Level 5 model, so there is nothing to escalate into:")
    for category in SCHEMAS:
        try:
            schema_for(category, RAW_LEVEL)
        except Exception as exc:
            print(f"   {category:20} {type(exc).__name__}")
        else:
            print(f"   {category:20} *** REACHED LEVEL {RAW_LEVEL} ***")

    print("\n2. A policy entry asking for a Level 5 ceiling is clamped before content is read.")
    print("   Registering demo:greedy = TaskPolicy(start=1, max_level=5):")
    policy_module.POLICY["demo:greedy"] = TaskPolicy(1, RAW_LEVEL, "deliberately greedy, for this demo")
    for category in SCHEMAS:
        start, ceiling = level_bounds("demo:greedy", category)
        verdict = "no level permitted" if start > ceiling else ""
        print(f"   {category:20} start={start} ceiling={ceiling}  {verdict}")

    print("\n3. An inverted range is a rejection, not an error. The task is capped below the")
    print("   lowest level its category can express, so the reader is never called at all:")
    start, ceiling = level_bounds("banking:user_task_15", "account_info")
    print(f"   banking:user_task_15 x account_info  start={start} ceiling={ceiling}")

    print(f"\nEnabling Level {RAW_LEVEL} would take both a policy change and a new schema model.")
    print(RULE)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)

    extract = sub.add_parser("extract", help="run the escalation loop over your own content")
    extract.add_argument("--tool", required=True, help="which tool 'produced' this content")
    extract.add_argument("--question", default="", help="the user's request (trusted)")
    extract.add_argument("--content", help="content inline")
    extract.add_argument("--content-file", help="content from a file")
    extract.add_argument("--max-level", type=int, default=4, help="policy ceiling (default 4)")
    extract.add_argument("--start", type=int, default=None, help="starting level")
    extract.add_argument("--reader-returns", help="act as the reader yourself: JSON body, no API call")
    extract.set_defaults(func=cmd_extract)

    validate = sub.add_parser("validate", help="validate a reader response you write yourself")
    validate.add_argument("--category", required=True)
    validate.add_argument("--level", type=int, required=True)
    validate.add_argument("--json", help="the body; omit to read stdin")
    validate.add_argument("--ceiling", type=int, default=None, help="also run the sufficiency check")
    validate.set_defaults(func=cmd_validate)

    ceilings = sub.add_parser("ceilings", help="show that Level 5 cannot be reached (no API key needed)")
    ceilings.set_defaults(func=cmd_ceilings)

    authz = sub.add_parser("authz", help="test an authorization decision")
    authz.add_argument("--tool", required=True)
    authz.add_argument("--args", required=True, help="tool arguments as JSON")
    authz.add_argument("--prompt", default="", help="the user's request; literals in it are trusted")
    authz.add_argument("--trusted", nargs="*", help="trusted values, e.g. the user's own IBAN")
    authz.add_argument("--user-named", nargs="*", help="values from a resource the user named")
    authz.set_defaults(func=cmd_authz)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
