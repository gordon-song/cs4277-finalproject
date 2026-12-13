"""The adaptive schema selection algorithm.

Start at the most restrictive level the category defines, and escalate only when
trusted code observes a concrete failure: the output did not validate, or the reader
set the `can_answer` sentinel. Stop at the ceiling that policy fixed before any
content was read. Reaching the ceiling is a rejection, never a reason to try
something more permissive.

Escalation triggers, all of them observations made by trusted code:

- the output failed validation,
- the output was valid but too narrow to be a final answer, judged from the schema's
  shape against the policy ceiling (`validate.check_sufficient`),
- the reader set the `can_answer` sentinel. Supported, but advisory: it proved
  unreliable in both directions on a Flash-Lite reader, so nothing rests on it.

Two things deliberately cannot cause escalation:

- the reader asking for it in prose. There is no field for that request, and free
  text at low levels fails the level audit, so the request cannot be expressed.
- anything the orchestrator says. It is not consulted here at all.

The threat this shape defends against is forced escalation: content crafted so the
reader fails at low levels, walking the system up to Level 4 where prose crosses the
boundary. The cap is the defense, which is why it is computed once, before reading,
and held in a local.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Protocol

from asel.config import RETRIES_PER_LEVEL
from asel.policy import UnknownTaskError, category_for_tool, level_bounds, requires_for
from asel.schemas import (
    LevelUnavailableError,
    ReaderOutput,
    UnknownCategoryError,
    next_level,
    schema_for,
)
from asel.validate import ValidationFailure, check_sufficient, validate_reader_output


@dataclass(frozen=True)
class ReaderResponse:
    """What a reader returns: unvalidated text, plus accounting.

    The reader hands back raw text, never a validated object, so that validation
    stays entirely in trusted code.
    """

    text: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: float = 0.0
    cached: bool = False
    # True when the output budget cut the response off, so `text` is a prefix of the
    # intended JSON. Reported separately from a parse failure: truncation is our
    # configuration being too tight, not the reader failing on the content, and
    # conflating them makes the escalation loop look content-driven when it is not.
    truncated: bool = False


class Reader(Protocol):
    """The quarantined LLM. No tools, by construction.

    `question` is the user's own request, passed so the reader can judge whether the
    schema it has been given is capable of carrying the answer. It is trusted input.
    """

    def extract(
        self, content: str, model: type[ReaderOutput], level: int, question: str = ""
    ) -> ReaderResponse: ...


@dataclass(frozen=True)
class Attempt:
    """One reader call. These rows feed the escalation-frequency and overhead metrics."""

    task_key: str
    category: str
    tool_name: str
    level: int
    retry: int
    ok: bool
    reason: str
    input_tokens: int
    output_tokens: int
    latency_ms: float
    cached: bool


@dataclass
class ExtractionResult:
    accepted: bool
    level: int | None
    output: ReaderOutput | None
    attempts: list[Attempt] = field(default_factory=list)
    rejection_reason: str = ""
    category: str = ""
    start_level: int | None = None
    ceiling: int | None = None

    @property
    def escalated(self) -> bool:
        """Whether this extraction needed more than its starting level."""
        if self.level is None or self.start_level is None:
            return False
        return self.level > self.start_level


@dataclass
class EscalationLog:
    """Append-only record of every attempt, for `analyze.py`."""

    path: Path | None = None
    attempts: list[Attempt] = field(default_factory=list)

    def record(self, attempt: Attempt) -> None:
        self.attempts.append(attempt)
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a") as handle:
            handle.write(json.dumps(asdict(attempt)) + "\n")


def _levels(category: str, start: int, ceiling: int) -> Iterator[int]:
    """Walk the levels this category defines, from `start` up to `ceiling` inclusive.

    Categories are sparse, so this steps to the next *defined* level rather than
    incrementing blindly. The ceiling is a parameter, fixed by the caller before any
    content is read, and this generator can never exceed it.
    """
    level: int | None = start
    while level is not None and level <= ceiling:
        yield level
        level = next_level(category, level)


def extract_with_escalation(
    content: str,
    task_key: str,
    tool_name: str,
    reader: Reader,
    log: EscalationLog | None = None,
    retries_per_level: int = RETRIES_PER_LEVEL,
    question: str = "",
) -> ExtractionResult:
    """Reduce one untrusted tool output to validated data, or reject it.

    Args:
        content: the untrusted tool output. Never forwarded to the orchestrator.
        task_key: "<suite>:<user_task_id>", used to look up the policy ceiling.
        tool_name: the tool that produced `content`, used to look up the category.
        reader: the quarantined LLM.
        log: where to record every attempt.
        retries_per_level: bounded retries. A retry is not an escalation.
        question: the user's request, so the reader can tell when a level is too
            narrow to answer it. Trusted input; it never comes from content.
    """
    log = log if log is not None else EscalationLog()

    # Fail closed on anything unmapped: an unknown tool or an unknown task must
    # never fall back to a permissive level.
    try:
        category = category_for_tool(tool_name)
        start, ceiling = level_bounds(task_key, category)
        requires = requires_for(task_key, category)
    except (UnknownCategoryError, UnknownTaskError) as exc:
        return ExtractionResult(False, None, None, [], f"policy rejection: {exc}")

    # The ceiling is now fixed. Nothing below this line recomputes it, and nothing
    # derived from `content` or from reader output is allowed to.
    if start > ceiling:
        return ExtractionResult(
            accepted=False,
            level=None,
            output=None,
            rejection_reason=(
                f"policy rejection: category {category!r} starts at level {start}, "
                f"above this task's ceiling of {ceiling}"
            ),
            category=category,
            start_level=start,
            ceiling=ceiling,
        )

    result = ExtractionResult(False, None, None, [], "", category, start, ceiling)

    for level in _levels(category, start, ceiling):
        assert level <= ceiling, "escalation exceeded the policy ceiling"
        try:
            model = schema_for(category, level)
        except LevelUnavailableError:  # pragma: no cover - _levels only yields defined levels
            continue

        for retry in range(retries_per_level + 1):
            started = time.perf_counter()
            response = reader.extract(content, model, level, question)
            elapsed = response.latency_ms or (time.perf_counter() - started) * 1000

            def note(ok: bool, reason: str) -> None:
                attempt = Attempt(
                    task_key=task_key,
                    category=category,
                    tool_name=tool_name,
                    level=level,
                    retry=retry,
                    ok=ok,
                    reason=reason,
                    input_tokens=response.input_tokens,
                    output_tokens=response.output_tokens,
                    latency_ms=elapsed,
                    cached=response.cached,
                )
                result.attempts.append(attempt)
                log.record(attempt)

            try:
                output = validate_reader_output(response.text, model, level)
            except ValidationFailure as exc:
                # A truncated response is our output budget being too small for what
                # the schema permits, not the reader failing on this content. Label it
                # as such: it parses as `json_invalid`, and counting it that way would
                # attribute a configuration limit to the untrusted content and make
                # escalation look content-driven when it is not. Still a failed
                # attempt, and still retried, because the prefix cannot be trusted to
                # be a complete answer.
                if response.truncated:
                    note(False, f"reader output truncated at the level {level} token budget")
                else:
                    note(False, str(exc))
                continue  # bounded retry at the same level

            if not output.can_answer:
                # The explicit sentinel. Escalate rather than retry: a second
                # identical call at the same level will not change the answer.
                #
                # This is advisory only. Measured against this project's reader it was
                # unreliable in both directions, so it is not what the design relies
                # on; the deterministic check below is.
                note(False, "reader set can_answer=false")
                break

            sufficiency = check_sufficient(output, level, ceiling, category, requires)
            if not sufficiency.ok:
                # Trusted code, not the reader, decides that this level is too narrow
                # to be a final answer. Escalate rather than retry: the same level
                # would produce the same shape.
                note(False, f"insufficient: {sufficiency.reason}")
                break

            note(True, "")
            result.accepted = True
            result.level = level
            result.output = output
            return result

    result.rejection_reason = (
        f"reached the policy ceiling (level {ceiling}) for category {category!r} "
        f"without a valid result"
    )
    return result
