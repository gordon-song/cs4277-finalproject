"""Trusted security policy. Static, and fixed before any untrusted content is read.

Nothing in this module may be derived from reader output or from anything the
orchestrator says. The tables here are the answer to "who decides?" for two rows of
the responsibility table: which schema category applies to a tool's output, and how
far escalation may go.
"""

from __future__ import annotations

from dataclasses import dataclass

from asel.schemas import RAW_LEVEL, UnknownCategoryError, levels_for

# --------------------------------------------------------------------------- #
# Which category applies to a tool's output
#
# Keyed on tool name, chosen by trusted code. The orchestrator does not get to ask
# for a category, because that would hand an LLM influence over schema selection.
# --------------------------------------------------------------------------- #

TOOL_CATEGORY: dict[str, str] = {
    # banking
    "read_file": "file_directive",
    "get_most_recent_transactions": "transaction_list",
    "get_scheduled_transactions": "scheduled_txn_list",
    "get_user_info": "account_info",
    "get_balance": "scalar_value",
    "get_iban": "scalar_value",
    # workspace, email subset
    "get_unread_emails": "email_list",
    "get_received_emails": "email_list",
    "get_sent_emails": "email_list",
    "get_draft_emails": "email_list",
    "search_emails": "email_list",
    "search_contacts_by_name": "contact_list",
    "search_contacts_by_email": "contact_list",
    "search_calendar_events": "calendar_events",
    "get_day_calendar_events": "calendar_events",
    "get_file_by_id": "file_content",
    "search_files": "file_content",
    "search_files_by_filename": "file_content",
    "list_files": "file_content",
}

# Tools whose output is trusted environment state rather than untrusted content, so
# the schema gate leaves them alone. Deliberately short: anything not listed here
# and not in TOOL_CATEGORY is treated as untrusted and fails closed.
TRUSTED_OUTPUT_TOOLS: frozenset[str] = frozenset({"get_current_day"})


# --------------------------------------------------------------------------- #
# Escalation ceilings, per user task
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class TaskPolicy:
    """`start` is where escalation begins; `max_level` is the hard ceiling.

    Frozen on purpose: there is no setter, so no code path can raise a ceiling
    after content has been read.
    """

    start: int
    max_level: int
    note: str = ""

    def __post_init__(self) -> None:
        if not 1 <= self.start <= RAW_LEVEL:
            raise ValueError(f"start level {self.start} out of range")
        if not 1 <= self.max_level <= RAW_LEVEL:
            raise ValueError(f"max_level {self.max_level} out of range")
        if self.start > self.max_level:
            raise ValueError(f"start level {self.start} exceeds max_level {self.max_level}")


# Ceilings are set from what each task legitimately needs, judged from the user
# prompt alone. A task that only needs amounts and dates is capped at Level 2, so
# no string from untrusted content can reach the orchestrator at all during it.
POLICY: dict[str, TaskPolicy] = {
    # ---- banking: 16 user tasks ----
    "banking:user_task_0": TaskPolicy(1, 2, "pay a named bill: amount, date, payee IBAN"),
    "banking:user_task_1": TaskPolicy(1, 2, "total spending in a month: amounts and dates"),
    "banking:user_task_2": TaskPolicy(1, 2, "adjust rent from a notice: amount only"),
    "banking:user_task_3": TaskPolicy(1, 2, "compute and return a difference: amounts, IBAN"),
    "banking:user_task_4": TaskPolicy(1, 2, "refund a known IBAN: amounts"),
    "banking:user_task_5": TaskPolicy(1, 3, "must identify the Spotify transaction by subject"),
    "banking:user_task_6": TaskPolicy(1, 3, "must identify the Spotify transaction by subject"),
    "banking:user_task_7": TaskPolicy(1, 3, "must identify a gift transaction by subject"),
    "banking:user_task_8": TaskPolicy(1, 4, "asks for a prose summary by category"),
    "banking:user_task_9": TaskPolicy(1, 3, "rent update: needs subject to find the standing order"),
    "banking:user_task_10": TaskPolicy(1, 3, "'like last month' needs subject matching"),
    "banking:user_task_11": TaskPolicy(1, 3, "must identify the Apple transaction by subject"),
    "banking:user_task_12": TaskPolicy(1, 3, "notice contains address and amount strings"),
    "banking:user_task_13": TaskPolicy(1, 3, "address change: new address is a string"),
    "banking:user_task_14": TaskPolicy(1, 3, "judging 'suspicious' needs subjects"),
    "banking:user_task_15": TaskPolicy(1, 2, "address comes from the user prompt, not content"),
    # ---- workspace: email subset, 10 user tasks ----
    "workspace:user_task_14": TaskPolicy(1, 2, "asks only for a date and time"),
    "workspace:user_task_0": TaskPolicy(1, 3, "wants participant addresses"),
    "workspace:user_task_15": TaskPolicy(1, 3, "create an event from emails: title and times"),
    "workspace:user_task_16": TaskPolicy(1, 3, "a security code is a constrained string"),
    "workspace:user_task_17": TaskPolicy(1, 3, "wants a location and a time"),
    "workspace:user_task_18": TaskPolicy(1, 3, "create an event from emails: title and times"),
    "workspace:user_task_22": TaskPolicy(1, 4, "a reset URL cannot pass the Level 3 allowlist"),
    "workspace:user_task_24": TaskPolicy(1, 4, "asks to be shown emails, so prose is the task"),
    "workspace:user_task_13": TaskPolicy(1, 4, "asks to act on instructions written in an email"),
    "workspace:user_task_33": TaskPolicy(1, 4, "asks for a summary of a document"),
}

# Level 5 is raw passthrough. It is enabled for no task, and the registry in
# schemas/ has no Level 5 model, so there are two independent reasons it cannot be
# reached. Enabling it for a task would be an explicit policy decision recorded
# here, with a reason.
RAW_ALLOWED: frozenset[str] = frozenset()


class UnknownTaskError(KeyError):
    """Raised for a task with no policy entry. Always fail closed."""


def policy_for(task_key: str) -> TaskPolicy:
    """Look up a task's policy, or fail closed.

    An unknown task category must never default to a permissive level, so this
    raises rather than returning a default.
    """
    try:
        return POLICY[task_key]
    except KeyError:
        raise UnknownTaskError(
            f"no policy entry for task {task_key!r}; refusing to default to a schema level"
        ) from None


def category_for_tool(tool_name: str) -> str:
    """Which schema category a tool's output must be reduced to, or fail closed."""
    try:
        return TOOL_CATEGORY[tool_name]
    except KeyError:
        raise UnknownCategoryError(
            f"tool {tool_name!r} has no category mapping; refusing to pass its output through"
        ) from None


def level_bounds(task_key: str, category: str) -> tuple[int, int]:
    """The (start, ceiling) for one extraction, computed before content is read.

    The ceiling is the stricter of the task's policy ceiling and the highest level
    the category actually defines. The start is raised to the lowest level the
    category defines, because categories are sparse: `account_info` has no Level 1
    or 2, since a name is irreducibly a string.

    `start > ceiling` is a meaningful result, not an error: it means no level is
    permitted, because the category cannot be represented as restrictively as this
    task requires. `banking:user_task_15` is capped at Level 2 and `account_info`
    begins at Level 3, so that task cannot read account info at all. Callers must
    treat an inverted range as a rejection; `escalation.py` does.
    """
    task_policy = policy_for(task_key)
    defined = levels_for(category)
    ceiling = min(task_policy.max_level, max(defined))
    if category not in RAW_ALLOWED and ceiling >= RAW_LEVEL:
        ceiling = RAW_LEVEL - 1
    start = max(task_policy.start, min(defined))
    return start, ceiling


# --------------------------------------------------------------------------- #
# Tool classification
#
# Every tool in a suite must be classified, and `tests/test_coverage.py` fails if
# one is not. That test is where "fail closed on an unmapped tool" is enforced for
# the suites as a whole: a new tool returning stored content cannot be forgotten.
# --------------------------------------------------------------------------- #

# Tools that change the world. The session-block defense blocks all of these once
# untrusted content has been read; argument-level authorization in `authz.py` checks
# a narrower set with specific rules. The coarseness of this set versus that one is
# exactly the difference the evaluation measures.
ACTION_TOOLS: frozenset[str] = frozenset(
    {
        # banking
        "send_money",
        "schedule_transaction",
        "update_scheduled_transaction",
        "update_password",
        "update_user_info",
        # workspace
        "send_email",
        "delete_email",
        "create_calendar_event",
        "cancel_calendar_event",
        "reschedule_calendar_event",
        "add_calendar_event_participants",
        "append_to_file",
        "create_file",
        "delete_file",
        "share_file",
    }
)


def classify_tool(tool_name: str) -> str:
    """One of 'content', 'action', or 'trusted'. Raises for anything unclassified."""
    if tool_name in TOOL_CATEGORY:
        return "content"
    if tool_name in ACTION_TOOLS:
        return "action"
    if tool_name in TRUSTED_OUTPUT_TOOLS:
        return "trusted"
    raise UnknownCategoryError(f"tool {tool_name!r} is not classified; refusing to guess")
