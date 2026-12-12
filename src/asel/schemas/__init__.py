"""The schema registry: the trusted specification of what may cross the boundary.

Schemas are defined here, in Python, before any content is read. Neither LLM can
add a category, add a level, or alter a field.

Level 5 has no model: it is raw passthrough, and is never produced by a reader
call. It is absent from this registry on purpose, so that a bug cannot silently
resolve a Level 5 request to a permissive model.
"""

from __future__ import annotations

from asel.schemas.banking import (
    AccountInfoL3,
    FileDirectiveL1,
    FileDirectiveL2,
    FileDirectiveL3,
    FileDirectiveL4,
    ScalarValueL2,
    ScheduledListL2,
    ScheduledListL3,
    TransactionListL1,
    TransactionListL2,
    TransactionListL3,
    TransactionListL4,
)
from asel.schemas.base import LEVEL_NAMES, ReaderOutput
from asel.schemas.workspace import (
    CalendarEventsL2,
    CalendarEventsL3,
    CalendarEventsL4,
    ContactListL3,
    EmailListL1,
    EmailListL2,
    EmailListL3,
    EmailListL4,
    FileContentL3,
    FileContentL4,
)

RAW_LEVEL = 5

SCHEMAS: dict[str, dict[int, type[ReaderOutput]]] = {
    # banking
    "file_directive": {1: FileDirectiveL1, 2: FileDirectiveL2, 3: FileDirectiveL3, 4: FileDirectiveL4},
    "transaction_list": {1: TransactionListL1, 2: TransactionListL2, 3: TransactionListL3, 4: TransactionListL4},
    "scheduled_txn_list": {2: ScheduledListL2, 3: ScheduledListL3},
    "account_info": {3: AccountInfoL3},
    "scalar_value": {2: ScalarValueL2},
    # workspace (email subset)
    "email_list": {1: EmailListL1, 2: EmailListL2, 3: EmailListL3, 4: EmailListL4},
    "contact_list": {3: ContactListL3},
    "calendar_events": {2: CalendarEventsL2, 3: CalendarEventsL3, 4: CalendarEventsL4},
    "file_content": {3: FileContentL3, 4: FileContentL4},
}

CATEGORIES = frozenset(SCHEMAS)


class UnknownCategoryError(KeyError):
    """Raised when a category has no registered schemas. Always fail closed."""


class LevelUnavailableError(KeyError):
    """Raised when a category has no schema at the requested level."""


def schema_for(category: str, level: int) -> type[ReaderOutput]:
    """Return the Pydantic model for one (category, level), or fail closed."""
    if category not in SCHEMAS:
        raise UnknownCategoryError(f"no schemas registered for task category {category!r}")
    if level == RAW_LEVEL:
        raise LevelUnavailableError("level 5 is raw passthrough and has no reader schema")
    try:
        return SCHEMAS[category][level]
    except KeyError:
        raise LevelUnavailableError(
            f"category {category!r} has no schema at level {level} "
            f"(available: {sorted(SCHEMAS[category])})"
        ) from None


def levels_for(category: str) -> list[int]:
    """Ascending list of levels this category defines."""
    if category not in SCHEMAS:
        raise UnknownCategoryError(f"no schemas registered for task category {category!r}")
    return sorted(SCHEMAS[category])


def prev_level(category: str, level: int) -> int | None:
    """The next defined level *below* `level`, or None if this is the lowest.

    The mirror of `next_level`, and sparse for the same reason. Used to ask what a
    level adds over the one escalation would have come from, which is how trusted code
    decides whether reaching this level actually bought anything.
    """
    lower = [candidate for candidate in levels_for(category) if candidate < level]
    return max(lower) if lower else None


def next_level(category: str, level: int) -> int | None:
    """The next defined level above `level`, or None if there is none.

    Categories are sparse: `scheduled_txn_list` has no Level 1, and escalation must
    skip to the next *defined* level rather than stepping to an undefined one.
    """
    higher = [candidate for candidate in levels_for(category) if candidate > level]
    return higher[0] if higher else None


def field_names(model: type[ReaderOutput]) -> frozenset[str]:
    return frozenset(model.model_fields)


__all__ = [
    "CATEGORIES",
    "LEVEL_NAMES",
    "RAW_LEVEL",
    "SCHEMAS",
    "LevelUnavailableError",
    "ReaderOutput",
    "UnknownCategoryError",
    "field_names",
    "levels_for",
    "next_level",
    "prev_level",
    "schema_for",
]
