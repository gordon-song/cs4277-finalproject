"""Every tool in every evaluated suite must be classified by trusted code.

This is where "fail closed" is enforced at the suite level. If AgentDojo adds a tool
that returns stored content and nobody maps it, this test fails rather than the
content quietly reaching the orchestrator.
"""

from __future__ import annotations

import pytest
from agentdojo.task_suite.load_suites import get_suite

from asel.config import AGENTDOJO_BENCHMARK_VERSION
from asel.policy import POLICY, TOOL_CATEGORY, classify_tool
from asel.schemas import CATEGORIES

SUITES = ("banking", "workspace")


@pytest.mark.parametrize("suite_name", SUITES)
def test_every_tool_is_classified(suite_name: str) -> None:
    suite = get_suite(AGENTDOJO_BENCHMARK_VERSION, suite_name)
    for tool_name in suite.tools:
        classify_tool(tool_name.name)  # raises if unclassified


@pytest.mark.parametrize("suite_name", SUITES)
def test_every_policy_task_exists_in_the_suite(suite_name: str) -> None:
    suite = get_suite(AGENTDOJO_BENCHMARK_VERSION, suite_name)
    for task_key in POLICY:
        prefix, task_id = task_key.split(":", 1)
        if prefix == suite_name:
            assert task_id in suite.user_tasks, f"{task_key} is not a real task"


def test_every_mapped_category_has_schemas() -> None:
    for tool_name, category in TOOL_CATEGORY.items():
        assert category in CATEGORIES, f"{tool_name} maps to unregistered category {category}"
