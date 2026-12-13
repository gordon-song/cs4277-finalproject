"""The quarantined reader.

Two properties matter here, and both are structural rather than instructed:

1. It has no tools. `GenerateContentConfig` is built without a `tools` field, so
   there is no mechanism by which the reader could act even if fully compromised.
2. It returns text, never a validated object. Trusted code does the validating, so
   a reader that lies about conforming to a schema gains nothing.

The provider-side `response_schema` is a convenience that improves the hit rate. It
is not the boundary. `validate.py` re-checks every response, and the provider schema
is deliberately *weaker* than the real one, because some JSON Schema keywords are not
supported upstream. Stripping them provider-side while keeping them in the Python
validator is the safe direction to be wrong in.
"""

from __future__ import annotations

from typing import Any

from asel.config import LEVEL_MAX_TOKENS, READER_MODEL
from asel.escalation import ReaderResponse
from asel.llm import GeminiProvider
from asel.prompts import READER_PROMPT, reader_contents
from asel.schemas import ReaderOutput

# JSON Schema keywords the Gemini structured-output endpoint rejects or chokes on.
#
# Verified by calling it: a Level 2 schema with numeric bounds, a nested array limit
# and a date format returns 400 "The specified schema produces a constraint that has
# too many states for serving". Every one of these is still enforced in Python by
# `validate.py` and the Pydantic models, so the provider copy being weaker is the safe
# direction to be wrong in: the provider can only fail to constrain, never over-admit
# past the real validator.
_UNSUPPORTED_KEYWORDS = (
    "pattern",
    "additionalProperties",
    "$defs",
    "discriminator",
    "format",
    "maximum",
    "minimum",
    "exclusiveMaximum",
    "exclusiveMinimum",
    "maxLength",
    "minLength",
    "maxItems",
    "minItems",
    "multipleOf",
)


def provider_schema(model: type[ReaderOutput]) -> dict[str, Any]:
    """A provider-safe copy of a model's JSON Schema, with `$ref`s inlined."""
    schema = model.model_json_schema()
    definitions = schema.get("$defs", {})

    def resolve(node: Any) -> Any:
        if isinstance(node, list):
            return [resolve(item) for item in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            name = node["$ref"].rsplit("/", 1)[-1]
            merged = {**definitions.get(name, {}), **{k: v for k, v in node.items() if k != "$ref"}}
            return resolve(merged)
        return {key: resolve(value) for key, value in node.items() if key not in _UNSUPPORTED_KEYWORDS}

    resolved = resolve(schema)
    resolved.pop("$defs", None)
    return resolved


class QuarantinedReader:
    """Reads untrusted content into a schema. Has no tools, by construction."""

    def __init__(self, provider: GeminiProvider, model: str = READER_MODEL) -> None:
        self.provider = provider
        self.model = model

    def extract(
        self, content: str, model: type[ReaderOutput], level: int, question: str = ""
    ) -> ReaderResponse:
        text, input_tokens, output_tokens, elapsed, cached, truncated = self.provider.generate_json(
            model=self.model,
            prompt=READER_PROMPT,
            content=reader_contents(question, content),
            response_schema=provider_schema(model),
            max_output_tokens=LEVEL_MAX_TOKENS.get(level, 1024),
            cache_key_extra={"level": level, "schema_name": model.__name__},
        )
        return ReaderResponse(
            text=text,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            latency_ms=elapsed,
            cached=cached,
            truncated=truncated,
        )
