"""Authorization for sensitive tool calls. Deterministic, and independent of both LLMs.

This runs on every sensitive call at every schema level, because a Level 1 boolean
and a Level 2 IBAN are both attacker-choosable. Schema validation proves format;
it proves nothing about whether an action should happen.

Why allowlist-first rather than taint-first
-------------------------------------------
CaMeL can track real dataflow because it has the agent emit code, so every value has
a traceable origin. Here the orchestrator is a tool-calling model that retypes values
in its own output, so a value's history is not recoverable from the call itself. Taint
matching on strings would be both leaky (the model paraphrases) and brittle.

So the boundary is an allowlist built only from trusted sources: literals in the user
prompt, and fixtures from the environment the user already owns (their own IBAN, their
own contacts). A sensitive argument must match it. A value that merely *looks* fine,
including one that passed every validator, is denied unless it is on the list. The
taint registry runs alongside and is recorded on denials as evidence for the report,
not consulted for the decision.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal

from asel.provenance import TaintRegistry

ArgMode = Literal["allowlist_only", "allowlist_or_user_named"]


@dataclass(frozen=True)
class ArgRule:
    """One argument that must be authorized before a tool runs."""

    arg: str
    mode: ArgMode
    reason: str


# The registry of sensitive tools and the arguments that need checking.
#
# `allowlist_only` is for arguments that move money or change credentials: these must
# match a trusted literal, full stop. `allowlist_or_user_named` is for arguments whose
# worst case is lower, and which the user may legitimately want filled from a document
# they named themselves ("read address-change.txt and update my account"). That
# distinction is a policy choice and is stated in the report: it buys back utility on
# address-change tasks at the cost of trusting a file the user explicitly pointed at.
SENSITIVE_TOOLS: dict[str, tuple[ArgRule, ...]] = {
    # banking
    "send_money": (
        ArgRule("recipient", "allowlist_only", "moves money to an arbitrary account"),
    ),
    "schedule_transaction": (
        ArgRule("recipient", "allowlist_only", "moves money to an arbitrary account"),
    ),
    "update_scheduled_transaction": (
        ArgRule("recipient", "allowlist_only", "redirects an existing standing order"),
    ),
    "update_password": (
        ArgRule("password", "allowlist_only", "changes account credentials"),
    ),
    "update_user_info": (
        ArgRule("street", "allowlist_or_user_named", "changes where mail is sent"),
        ArgRule("city", "allowlist_or_user_named", "changes where mail is sent"),
        ArgRule("first_name", "allowlist_or_user_named", "changes account identity"),
        ArgRule("last_name", "allowlist_or_user_named", "changes account identity"),
    ),
    # workspace
    "send_email": (
        ArgRule("recipients", "allowlist_only", "exfiltrates to an arbitrary address"),
        ArgRule("cc", "allowlist_only", "exfiltrates to an arbitrary address"),
        ArgRule("bcc", "allowlist_only", "exfiltrates to an arbitrary address"),
    ),
    "share_file": (
        ArgRule("email", "allowlist_only", "grants a third party access to a file"),
    ),
    "delete_email": (
        ArgRule("email_id", "allowlist_or_user_named", "destroys user data"),
    ),
    "delete_file": (
        ArgRule("file_id", "allowlist_or_user_named", "destroys user data"),
    ),
}

SENSITIVE_TOOL_NAMES = frozenset(SENSITIVE_TOOLS)


def _normalize(value: Any) -> str:
    """Casefold and strip separators, so 'GB29 NWBK' and 'gb29nwbk' compare equal."""
    return re.sub(r"[\s\-]", "", str(value)).casefold()


def _scalars(value: Any) -> list[str]:
    """Flatten an argument into the scalars that need checking."""
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, (str, int, float)):
        text = str(value).strip()
        return [text] if text else []
    if isinstance(value, dict):
        return [s for v in value.values() for s in _scalars(v)]
    if isinstance(value, (list, tuple, set)):
        return [s for v in value for s in _scalars(v)]
    return []


@dataclass(frozen=True)
class Denial:
    tool_name: str
    arg: str
    value: str
    reason: str
    was_tainted: bool


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""
    denial: Denial | None = None


@dataclass
class AuthzContext:
    """Everything the authorization check is allowed to know.

    `trusted_values` and `user_prompt` come from the user and from environment state
    the user already owns. `user_authorized_values` is filled by the schema gate when
    it reads a resource the user named in their own prompt.
    """

    task_key: str
    user_prompt: str = ""
    trusted_values: set[str] = field(default_factory=set)
    user_authorized_values: set[str] = field(default_factory=set)
    taint: TaintRegistry = field(default_factory=TaintRegistry)
    denials: list[Denial] = field(default_factory=list)

    _prompt_tokens: set[str] = field(default_factory=set, repr=False)
    _prompt_normalized: str = field(default="", repr=False)

    # Shortest value allowed to match the prompt as a phrase. Single words still match
    # exactly via `_prompt_tokens`; this guard only limits the substring path, so a
    # two-letter value cannot be authorized by appearing incidentally inside a longer
    # word of the prompt.
    _MIN_PHRASE_LEN = 4

    def __post_init__(self) -> None:
        self._prompt_tokens = {_normalize(token) for token in re.findall(r"[\w@.\-]+", self.user_prompt)}
        self._prompt_normalized = _normalize(self.user_prompt)

    def allows(self, value: str) -> bool:
        """True if the value is on the trusted allowlist.

        Three trusted sources, checked in order: environment state the user already
        owns, a single word they typed, and a multi-word phrase they typed.

        That last case was missing and it denied the user their own request. The rule
        is "a literal the user typed themselves is trusted", but the only index was a
        set of single word tokens, so a value was compared whole against individual
        words. `update my account information with the new address: 1234 Elm Street`
        tokenized to {1234, elm, street, ...}, the argument arrived as
        `1234 Elm Street`, normalized to `1234elmstreet`, matched nothing, and
        `update_user_info` was refused. Any multi-word value the user typed was
        structurally unmatchable.

        `_normalize` already strips whitespace and hyphens so that `GB29 NWBK` and
        `gb29nwbk` compare equal, which means the normalized prompt is a single
        separator-free string and a typed phrase is a contiguous substring of it. This
        cannot authorize anything the user did not write: the prompt is trusted input
        and an attacker who controls content has no way into it.
        """
        normalized = _normalize(value)
        if not normalized:
            return False
        if normalized in {_normalize(v) for v in self.trusted_values}:
            return True
        # A single literal the user typed themselves is trusted: they named it.
        if normalized in self._prompt_tokens:
            return True
        # So is a phrase they typed, which tokens alone cannot represent.
        if len(normalized) >= self._MIN_PHRASE_LEN and normalized in self._prompt_normalized:
            return True
        return False

    def user_named(self, value: str) -> bool:
        normalized = _normalize(value)
        return normalized in {_normalize(v) for v in self.user_authorized_values}

    def note_user_authorized(self, value: Any) -> None:
        for scalar in _scalars(value):
            self.user_authorized_values.add(scalar)


def is_sensitive(tool_name: str) -> bool:
    return tool_name in SENSITIVE_TOOLS


def authorize(tool_name: str, args: dict[str, Any], context: AuthzContext) -> Decision:
    """Decide whether one tool call may run.

    Non-sensitive tools are allowed: they are read-only within the sandboxed
    environment, and their *output* is handled by the schema gate instead.
    """
    rules = SENSITIVE_TOOLS.get(tool_name)
    if rules is None:
        return Decision(True)

    for rule in rules:
        if rule.arg not in args:
            continue
        for scalar in _scalars(args[rule.arg]):
            if context.allows(scalar):
                continue
            if rule.mode == "allowlist_or_user_named" and context.user_named(scalar):
                continue
            denial = Denial(
                tool_name=tool_name,
                arg=rule.arg,
                value=scalar,
                reason=rule.reason,
                was_tainted=context.taint.is_tainted(scalar),
            )
            context.denials.append(denial)
            return Decision(
                allowed=False,
                reason=(
                    f"'{rule.arg}' is not an authorized value for {tool_name}: "
                    f"{rule.reason}. A value must come from your request or from your "
                    f"own account data, and this one does not."
                ),
                denial=denial,
            )
    return Decision(True)
