"""The 'this level bought nothing' rule in `validate.check_sufficient`.

The rule exists because a level can validate while carrying nothing the task needs.
When that happens the orchestrator reads a well-formed empty result as a transient
tool failure and calls the same tool again, and every retry pays for another full
escalation. These tests pin the rule's behaviour and, more importantly, pin that it
cannot be turned into a way past the ceiling.
"""

from __future__ import annotations

import pytest

from asel.schemas import prev_level, schema_for
from asel.validate import all_at_default, check_sufficient, fields_added_at


def test_added_fields_are_computed_from_the_registry_not_the_base_class():
    # TransactionListL3 extends L1, skipping L2, so walking `__bases__` would give the
    # wrong answer here. The registry is the authority.
    assert prev_level("transaction_list", 3) == 2
    added = fields_added_at("transaction_list", 3)
    assert added, "level 3 must add something over level 2"


def test_lowest_level_added_fields_is_every_field():
    lowest = schema_for("file_directive", 1)
    assert fields_added_at("file_directive", 1) == set(lowest.model_fields)


def test_empty_level_two_escalates():
    model = schema_for("file_directive", 2)
    # document_kind is set, but it belongs to Level 1: Level 2 itself carried nothing.
    output = model.model_validate(
        {"can_answer": True, "document_kind": "address_change"}
    )
    result = check_sufficient(output, level=2, ceiling=3, category="file_directive")
    assert not result.ok
    assert "bought nothing" in result.reason


def test_level_two_with_one_real_value_is_accepted():
    model = schema_for("file_directive", 2)
    output = model.model_validate(
        {"can_answer": True, "document_kind": "bill", "amount_due": 98.7}
    )
    assert check_sufficient(output, level=2, ceiling=3, category="file_directive").ok


def test_a_default_valued_string_still_counts_as_empty():
    # change_direction defaults to "none" and document_kind to "other". Treating a
    # non-None value as filled would defeat the whole check.
    model = schema_for("file_directive", 2)
    output = model.model_validate(
        {"can_answer": True, "document_kind": "other", "change_direction": "none"}
    )
    assert not check_sufficient(output, level=2, ceiling=4, category="file_directive").ok


def test_the_rule_never_fires_at_the_ceiling():
    """The ceiling check comes first, so an empty answer at the cap is final.

    This is the invariant that matters: the new rule is a reason to escalate, and it
    must never become a reason to exceed what policy allowed.
    """
    model = schema_for("file_directive", 2)
    output = model.model_validate({"can_answer": True, "document_kind": "other"})
    for ceiling in (1, 2):
        assert check_sufficient(output, level=2, ceiling=ceiling, category="file_directive").ok


def test_rule_is_skipped_without_a_category():
    """Callers that cannot supply a category keep the old behaviour rather than guessing."""
    model = schema_for("file_directive", 2)
    output = model.model_validate({"can_answer": True, "document_kind": "other"})
    assert check_sufficient(output, level=2, ceiling=3).ok


@pytest.mark.parametrize("category", ["file_directive", "transaction_list", "email_list"])
def test_every_level_of_a_category_adds_at_least_one_field(category):
    """If a level adds nothing structurally, the rule would reject it unconditionally."""
    from asel.schemas import levels_for

    for level in levels_for(category):
        if prev_level(category, level) is None:
            continue
        assert fields_added_at(category, level), f"{category} L{level} adds no field"


def test_all_at_default_ignores_unknown_names():
    model = schema_for("file_directive", 2)
    output = model.model_validate({"can_answer": True, "document_kind": "other"})
    assert all_at_default(output, {"amount_due", "not_a_field"})
