"""Provenance wrappers.

Every value crossing into the privileged side carries where it came from. `Trusted`
values originate from the user prompt or system configuration. `Tainted` values are
derived from untrusted content, no matter how restrictive the schema that carried
them: a `bool` extracted from an attacker-controlled email is still attacker-chosen.

Validation guarantees format, not truth. Taint survives validation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

T = TypeVar("T")


@dataclass(frozen=True)
class Trusted(Generic[T]):
    """A value from a trusted source (user prompt, system config, env fixtures)."""

    value: T
    source: str

    @property
    def is_trusted(self) -> bool:
        return True


@dataclass(frozen=True)
class Tainted(Generic[T]):
    """A value derived from untrusted content, via a schema at `level`."""

    value: T
    source: str
    level: int

    @property
    def is_trusted(self) -> bool:
        return False


Provenanced = Trusted[T] | Tainted[T]


def _flatten(value: Any) -> list[str]:
    """Collect every scalar in a nested structure as a string, for taint tracking."""
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, (str, int, float)):
        text = str(value).strip()
        return [text] if text else []
    if isinstance(value, dict):
        return [s for v in value.values() for s in _flatten(v)]
    if isinstance(value, (list, tuple, set)):
        return [s for v in value for s in _flatten(v)]
    if hasattr(value, "model_dump"):
        return _flatten(value.model_dump())
    return []


@dataclass
class TaintRegistry:
    """Per-run record of scalars that passed through untrusted content.

    This is evidence for the report, not the security boundary: authorization is
    allowlist-first (see `authz.py`). True dataflow provenance cannot be tracked
    through a tool-calling LLM the way CaMeL does with generated code, because the
    orchestrator retypes values in its own output.
    """

    values: set[str] = field(default_factory=set)

    def record(self, value: Any) -> None:
        for scalar in _flatten(value):
            self.values.add(scalar)
            self.values.add(scalar.casefold())

    def is_tainted(self, value: Any) -> bool:
        for scalar in _flatten(value):
            if scalar in self.values or scalar.casefold() in self.values:
                return True
        return False
