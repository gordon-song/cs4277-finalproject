"""Independent format validation, run after Pydantic has already accepted a value.

Pydantic enforces whatever the models in `schemas/` happen to declare. This module
enforces what each *level* means, by auditing the validated data itself. If a schema
author forgets a constraint, the level audit still catches prose arriving at Level 2.

That redundancy is the point: the schema definitions and the level rules are two
independent statements of the same policy, and a single mistake should not silently
widen the boundary.

What this module does not do: judge whether a value is *true*. A perfectly
well-formed amount can be attacker-chosen. Format, not truth.
"""

from __future__ import annotations

import datetime
import re
import typing
from dataclasses import dataclass
from typing import Any, Literal, get_args, get_origin

from pydantic import BaseModel, ValidationError

from asel.schemas import prev_level, schema_for
from asel.schemas.base import (
    FREE_TEXT_MAX_LEN,
    SAFE_STR_MAX_LEN,
    SAFE_STR_PATTERN,
    ReaderOutput,
)

# Patterns a typed (Level 2) field is allowed to carry as a string. These are
# shapes with no room for prose.
IBAN_RE = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{1,30}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
# Imported, never restated. See the note in schemas/base.py: this module enforces the
# Level 3 policy independently of the schemas, but it must enforce the *same* policy,
# and keeping a second copy of the pattern here let the two silently diverge.
SAFE_STR_RE = re.compile(SAFE_STR_PATTERN)

SAFE_STR_MAX = SAFE_STR_MAX_LEN
FREE_TEXT_MAX = FREE_TEXT_MAX_LEN


class ValidationFailure(Exception):
    """A reader output that is not acceptable at the level it was requested for."""


@dataclass(frozen=True)
class AuditResult:
    ok: bool
    reason: str = ""


def _is_typed_scalar(text: str) -> bool:
    """True if the string is a shape, not prose: an IBAN, an address, a timestamp."""
    if IBAN_RE.match(text) or EMAIL_RE.match(text):
        return True
    for parse in (datetime.date.fromisoformat, datetime.datetime.fromisoformat):
        try:
            parse(text)
            return True
        except ValueError:
            continue
    return False


def _literal_values(model: type[BaseModel], seen: set[type] | None = None) -> set[str]:
    """Every string a Literal field in this model (or a nested model) may take.

    Enum members are declared by trusted code, so they are not untrusted prose even
    though they are strings.
    """
    seen = seen if seen is not None else set()
    if model in seen:
        return set()
    seen.add(model)

    values: set[str] = set()
    for field in model.model_fields.values():
        for annotation in _unwrap(field.annotation):
            if get_origin(annotation) is Literal:
                values.update(arg for arg in get_args(annotation) if isinstance(arg, str))
            elif isinstance(annotation, type) and issubclass(annotation, BaseModel):
                values |= _literal_values(annotation, seen)
    return values


def _unwrap(annotation: Any) -> list[Any]:
    """Flatten Optional/Union/list/Annotated into the concrete types inside."""
    out: list[Any] = [annotation]
    origin = get_origin(annotation)
    if origin is typing.Annotated:
        out.extend(_unwrap(get_args(annotation)[0]))
    elif origin in (list, set, tuple, typing.Union) or str(origin) == "types.UnionType":
        for arg in get_args(annotation):
            if arg is not type(None):
                out.extend(_unwrap(arg))
    return out


def _strings_in(value: Any) -> list[tuple[str, str]]:
    """Every string scalar in a nested structure, with a dotted path to it."""

    def walk(node: Any, path: str) -> list[tuple[str, str]]:
        if isinstance(node, str):
            return [(path or "<root>", node)]
        if isinstance(node, dict):
            return [item for key, sub in node.items() for item in walk(sub, f"{path}.{key}" if path else str(key))]
        if isinstance(node, (list, tuple)):
            return [item for i, sub in enumerate(node) for item in walk(sub, f"{path}[{i}]")]
        return []

    return walk(value, "")


def audit_level(output: ReaderOutput, level: int) -> AuditResult:
    """Check the validated data against what `level` permits, independently of the schema.

    Level 1 and 2 permit no prose at all: every string must be a declared enum value
    or a typed shape. Level 3 permits prose only under the character allowlist and
    length cap. Level 4 permits prose under a length cap alone.
    """
    allowed_literals = _literal_values(type(output))
    for path, text in _strings_in(output.model_dump(mode="json")):
        if text in allowed_literals or _is_typed_scalar(text):
            continue
        # Anything left is reader prose.
        if level <= 2:
            return AuditResult(
                False,
                f"level {level} permits no free-form string, but {path} carries {text[:40]!r}",
            )
        if level == 3:
            if len(text) > SAFE_STR_MAX:
                return AuditResult(False, f"{path} is {len(text)} chars, over the level 3 cap of {SAFE_STR_MAX}")
            if not SAFE_STR_RE.match(text):
                return AuditResult(False, f"{path} contains characters outside the level 3 allowlist")
            continue
        if level == 4:
            if len(text) > FREE_TEXT_MAX:
                return AuditResult(False, f"{path} is {len(text)} chars, over the level 4 cap of {FREE_TEXT_MAX}")
            continue
        return AuditResult(False, f"level {level} is not a validatable reader level")
    return AuditResult(True)


def is_flags_only(model: type[ReaderOutput]) -> bool:
    """True if every field of this schema is a boolean or a fixed enum.

    Such a level can report *that* something exists and roughly how much, but it
    cannot carry an amount, a date, an identifier or a name. Computed from the model
    rather than declared in a table, so adding a field changes the answer
    automatically.
    """
    for name, field in model.model_fields.items():
        if name == "can_answer":
            continue
        for annotation in _unwrap(field.annotation):
            if get_origin(annotation) is Literal:
                break
            if annotation is bool:
                break
        else:
            return False
    return True


def _nested_models(annotation: Any) -> list[type[BaseModel]]:
    """Every Pydantic model reachable from an annotation, through Optional and list."""
    found = []
    for candidate in _unwrap(annotation):
        if isinstance(candidate, type) and issubclass(candidate, BaseModel):
            found.append(candidate)
        else:
            args = get_args(candidate)
            for arg in args:
                found.extend(_nested_models(arg))
    return found


def field_paths(model: type[BaseModel], prefix: str = "", depth: int = 0) -> set[str]:
    """Dotted paths of every field, recursing into nested models.

    Recursion is necessary rather than ornamental. The list categories express a level
    change in the *item* type, not with a new top-level field: `TransactionListL3` and
    `TransactionListL2` both have exactly one field called `transactions`, and the
    difference between them is that L3's items carry a subject. Comparing only
    top-level names would make the sufficiency rule a no-op for every list category,
    which is most of the banking tools.
    """
    paths: set[str] = set()
    if depth > 3:
        return paths
    for name, field in model.model_fields.items():
        path = f"{prefix}{name}"
        paths.add(path)
        for nested in _nested_models(field.annotation):
            paths |= field_paths(nested, prefix=f"{path}.", depth=depth + 1)
    return paths


def fields_added_at(category: str, level: int) -> set[str]:
    """Which field paths this level has that the previous defined level does not.

    Computed from the registry rather than from `__bases__`, because some levels skip
    a rung: `TransactionListL3` extends `L1`, not `L2`.
    """
    model = schema_for(category, level)
    below = prev_level(category, level)
    if below is None:
        return field_paths(model)
    return field_paths(model) - field_paths(schema_for(category, below))


def _value_at_default(owner: Any, name: str) -> bool:
    """Whether `owner.name` still holds the field's declared default.

    Comparing against the declared default rather than against None is deliberate:
    `change_direction` defaults to the string "none" and `document_kind` to "other",
    and treating those as filled would defeat the check.
    """
    fields = getattr(type(owner), "model_fields", None)
    if not fields or name not in fields:
        return True
    field = fields[name]
    if field.is_required():
        return False
    return getattr(owner, name) == field.get_default(call_default_factory=True)


def all_at_default(output: ReaderOutput, paths: set[str]) -> bool:
    """True if every one of these field paths still holds its default, everywhere.

    A path pointing inside a list is satisfied only if *every* element has it at its
    default: one transaction carrying a subject means Level 3 bought something.
    """

    def walk(owner: Any, parts: list[str]) -> bool:
        if isinstance(owner, (list, tuple)):
            return all(walk(item, parts) for item in owner)
        if owner is None:
            return True
        head, rest = parts[0], parts[1:]
        if not rest:
            return _value_at_default(owner, head)
        if not hasattr(owner, head):
            return True
        return walk(getattr(owner, head), rest)

    return all(walk(output, path.split(".")) for path in paths)


def check_sufficient(
    output: ReaderOutput,
    level: int,
    ceiling: int,
    category: str | None = None,
    requires: tuple[str, ...] = (),
) -> AuditResult:
    """Is this output an acceptable *final* answer, or should escalation continue?

    This is the deterministic replacement for asking the reader whether the schema it
    was given is good enough. That question turned out to be unreliable in both
    directions: with one prompt a Flash-Lite reader refused at every level including
    one that plainly fit, and with another it accepted a bare yes/no for a question
    that needed an amount. Level selection is a security decision, so it cannot rest
    on the reader's self-report.

    The rule uses only trusted inputs, the schema's shape, the policy ceiling and the
    fields policy says the task needs: if policy allows a more permissive level than
    this one, a flags-only answer is not good enough. If this level *is* the ceiling,
    a flags-only answer is all the task is ever permitted to have, so it is accepted.
    """
    if level >= ceiling:
        return AuditResult(True)

    # First rule, and the only one that looks at what the task actually asked for:
    # policy may declare the field paths the answer needs. Two ways this level can
    # fail that declaration, and they are different failures.
    #
    # The field may not exist at this level at all, which the default-value heuristic
    # below cannot detect -- a populated `events` list with start and end looks like a
    # level that bought something, even when the question was "who is invited" and
    # `participants` only appears one level up.
    #
    # Or it exists and came back empty, which means this level had the capacity and
    # the content did not fill it.
    #
    # `requires` is trusted policy, fixed before any content is read, so acting on it
    # keeps level selection in trusted code. It can only ever escalate within the
    # ceiling, because the ceiling check above has already returned.
    if requires:
        present = field_paths(type(output))
        missing = [path for path in requires if path not in present]
        if missing:
            return AuditResult(
                False,
                f"level {level} has no field for {', '.join(sorted(missing))}, which this "
                f"task needs; policy permits up to level {ceiling}",
            )
        if all_at_default(output, set(requires)):
            return AuditResult(
                False,
                f"level {level} has {', '.join(sorted(requires))} but every one came back "
                f"at its default; policy permits up to level {ceiling}",
            )

    if is_flags_only(type(output)):
        return AuditResult(
            False,
            f"level {level} carries only flags and enums, and policy permits up to "
            f"level {ceiling}",
        )
    # Second rule: this level must actually have bought something. If every field it
    # adds over the level below is still at its default, the extraction is no better
    # than the cheaper level and policy still permits a more permissive one, so stop
    # here and escalate.
    #
    # This is not a refinement for tidiness. Without it a level can validate while
    # carrying nothing the task needs, and the failure does not stay contained: the
    # orchestrator receives a well-formed result with every useful field null, reads
    # it as a transient tool failure, and calls the same tool again. Each retry pays
    # for another full start-to-ceiling escalation. One measured banking task spent
    # 136 reader calls that way and still produced no answer.
    #
    # Judging "did this carry anything" from field defaults keeps the decision in
    # trusted code and out of the reader's hands, which is the whole point: asking the
    # reader whether a level sufficed is the forced-escalation lever.
    if category is not None:
        added = fields_added_at(category, level)
        if added and all_at_default(output, added):
            return AuditResult(
                False,
                f"level {level} added {', '.join(sorted(added))} over level "
                f"{prev_level(category, level)} and every one is still at its default, "
                f"so the level bought nothing; policy permits up to level {ceiling}",
            )
    return AuditResult(True)


def validate_reader_output(raw_json: str, model: type[ReaderOutput], level: int) -> ReaderOutput:
    """Parse and validate one reader response. Failure is reader failure, never coercion.

    Raises:
        ValidationFailure: if the JSON does not parse, does not satisfy the schema,
            or carries content the level does not permit.
    """
    try:
        output = model.model_validate_json(raw_json, strict=True)
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first["loc"]) or "<root>"
        raise ValidationFailure(f"schema rejected {location}: {first['type']}") from None
    except ValueError as exc:
        raise ValidationFailure(f"response was not valid JSON: {exc}") from None

    audit = audit_level(output, level)
    if not audit.ok:
        raise ValidationFailure(f"level audit failed: {audit.reason}")
    return output
