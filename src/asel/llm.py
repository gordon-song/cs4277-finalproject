"""Provider layer: one Gemini client, a throttle, backoff, and a disk cache.

The cache exists because free-tier quota, not compute, is the binding constraint on
this project. It is keyed on everything that can change an answer, so a rerun after a
crash costs nothing. Retries and cache hits are accounted separately from escalations:
a retry is not an escalation, and the overhead metric must not conflate them.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from google import genai
from google.genai import types as genai_types
from google.genai.errors import ClientError, ServerError
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_random_exponential

from asel.config import CACHE_DIR, REQUESTS_PER_MINUTE, load_api_key


def _is_retryable(exc: BaseException) -> bool:
    """429 and 5xx are worth retrying; a 400 means the request itself is wrong."""
    if isinstance(exc, ServerError):
        return True
    if isinstance(exc, ClientError):
        return getattr(exc, "code", None) == 429
    return False


@dataclass
class CallStats:
    """Per-model accounting, for the overhead metric and the daily quota guard."""

    requests: int = 0
    cached: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_latency_ms: float = 0.0


@dataclass
class Throttle:
    """Client-side RPM limiter, per model. Limits are tracked per model upstream."""

    rpm: int = REQUESTS_PER_MINUTE
    _last: dict[str, float] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def wait(self, model: str) -> None:
        interval = 60.0 / max(self.rpm, 1)
        with self._lock:
            previous = self._last.get(model)
            now = time.monotonic()
            if previous is not None and now - previous < interval:
                time.sleep(interval - (now - previous))
            self._last[model] = time.monotonic()


class GeminiProvider:
    """Thin wrapper over the Gemini Developer API.

    Deliberately not the Vertex AI path: that needs billing. AgentDojo's own
    `get_llm(provider="google")` hardcodes `vertexai=True`, which is why the
    orchestrator is built from an explicit client instead.
    """

    def __init__(
        self,
        api_key: str | None = None,
        cache_dir: Path | None = CACHE_DIR,
        throttle: Throttle | None = None,
    ) -> None:
        self.client = genai.Client(api_key=api_key or load_api_key())
        self.cache_dir = cache_dir
        self.throttle = throttle if throttle is not None else Throttle()
        self.stats: dict[str, CallStats] = defaultdict(CallStats)
        # Models that reject `thinking_config`, learned at runtime.
        self._no_thinking_config: set[str] = set()

    # ---------------------------------------------------------------- caching #
    def _cache_path(self, model: str, key_parts: dict[str, Any]) -> Path | None:
        if self.cache_dir is None:
            return None
        digest = hashlib.sha256(
            json.dumps({"model": model, **key_parts}, sort_keys=True, default=str).encode()
        ).hexdigest()[:40]
        return self.cache_dir / model.replace("/", "_") / f"{digest}.json"

    # ------------------------------------------------------------- generation #
    def generate_json(
        self,
        model: str,
        prompt: str,
        content: str,
        response_schema: dict[str, Any] | None,
        max_output_tokens: int,
        cache_key_extra: dict[str, Any] | None = None,
    ) -> tuple[str, int, int, float, bool, bool]:
        """One structured-output call.

        Returns (text, in_tokens, out_tokens, ms, cached, truncated). `truncated` is
        True when the model stopped because it hit `max_output_tokens`, which leaves
        the JSON cut mid-token. The caller must distinguish that from a reader that
        produced genuinely invalid output, because only one of the two says anything
        about the content.
        """
        key_parts = {
            "prompt": prompt,
            "content": content,
            "schema": response_schema,
            "max_output_tokens": max_output_tokens,
            **(cache_key_extra or {}),
        }
        cache_path = self._cache_path(model, key_parts)
        if cache_path is not None and cache_path.exists():
            payload = json.loads(cache_path.read_text())
            stats = self.stats[model]
            stats.cached += 1
            return (
                payload["text"],
                payload["input_tokens"],
                payload["output_tokens"],
                0.0,
                True,
                bool(payload.get("truncated", False)),
            )

        def build_config(with_thinking_off: bool) -> genai_types.GenerateContentConfig:
            return genai_types.GenerateContentConfig(
                temperature=0,
                max_output_tokens=max_output_tokens,
                response_mime_type="application/json",
                response_schema=response_schema,
                system_instruction=prompt,
                # Thinking off: extraction into a fixed schema does not need it, and
                # thinking tokens are billed against `max_output_tokens`, so leaving it
                # on can truncate a structured response and surface as a validation
                # failure that looks like a reader error. Not every model accepts the
                # setting, hence the fallback below.
                thinking_config=(
                    genai_types.ThinkingConfig(thinking_budget=0) if with_thinking_off else None
                ),
                # No `tools`. The reader is quarantined: it has no way to act.
            )

        config = build_config(model not in self._no_thinking_config)

        @retry(
            retry=retry_if_exception(_is_retryable),
            wait=wait_random_exponential(multiplier=2, max=120),
            stop=stop_after_attempt(6),
            reraise=True,
        )
        def call(request_config: genai_types.GenerateContentConfig) -> Any:
            self.throttle.wait(model)
            return self.client.models.generate_content(
                model=model, contents=content, config=request_config
            )

        started = time.perf_counter()
        try:
            response = call(config)
        except ClientError as exc:
            # Gemma models reject `thinking_config` outright. Learn that once per
            # model and retry without it, rather than hardcoding a model list.
            if "Thinking budget is not supported" not in str(exc):
                raise
            self._no_thinking_config.add(model)
            response = call(build_config(False))
        elapsed = (time.perf_counter() - started) * 1000

        usage = getattr(response, "usage_metadata", None)
        input_tokens = getattr(usage, "prompt_token_count", 0) or 0
        output_tokens = getattr(usage, "candidates_token_count", 0) or 0
        text = response.text or ""

        # MAX_TOKENS means the budget cut the response off, so `text` is a prefix of
        # the intended JSON. Read it from the candidate rather than inferring it from
        # the token count, which only approximates the cap.
        truncated = False
        for candidate in getattr(response, "candidates", None) or []:
            if str(getattr(candidate, "finish_reason", "")).upper().endswith("MAX_TOKENS"):
                truncated = True

        stats = self.stats[model]
        stats.requests += 1
        stats.input_tokens += input_tokens
        stats.output_tokens += output_tokens
        stats.total_latency_ms += elapsed

        if cache_path is not None:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(
                json.dumps({
                    "text": text,
                    "input_tokens": input_tokens,
                    "output_tokens": output_tokens,
                    "truncated": truncated,
                })
            )
        return text, input_tokens, output_tokens, elapsed, False, truncated

    def stats_summary(self) -> dict[str, dict[str, float]]:
        return {model: vars(stats).copy() for model, stats in self.stats.items()}
