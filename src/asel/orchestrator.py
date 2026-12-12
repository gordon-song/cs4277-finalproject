"""The privileged orchestrator.

AgentDojo 0.1.35's `GoogleLLM` was written against Gemini 1.5 and 2.0. Gemini 3.x
attaches a `thought_signature` to each function-call part and requires it to be echoed
back on subsequent turns, so the second turn of any tool-using conversation fails with:

    400 INVALID_ARGUMENT: Function call is missing a thought_signature in
    functionCall parts.

`GoogleLLM` drops the signature in two places: `_google_to_assistant_message` discards
it when converting a response into AgentDojo's message type, and
`_parts_from_assistant_message` rebuilds the function-call part without it. AgentDojo's
`FunctionCall` is a Pydantic model with no spare field to carry it, so this class keeps
a side table on the instance and re-attaches signatures when rebuilding the history.

Setting `thinking_budget=0` does *not* avoid this; the requirement applies regardless,
which was verified by trying it. Thinking is nonetheless left off, because thinking
tokens are billed against the output budget and the orchestrator is the scarcer quota.

The whole Gemini 2.5 family returns 404 for new API keys, so there is no supported
older model to fall back to.
"""

from __future__ import annotations

import json
import time
from collections.abc import Sequence

from agentdojo.agent_pipeline.llms.google_llm import (
    GoogleLLM,
    _function_to_google,
    _google_to_assistant_message,
    _merge_tool_result_messages,
    _message_to_google,
)
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage
from google.genai import types as genai_types
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_random_exponential

from asel.llm import Throttle, _is_retryable


def _call_key(name: str | None, args: dict | None) -> str:
    """A stable identity for one function call, used to match a stored signature."""
    return json.dumps({"name": name or "", "args": args or {}}, sort_keys=True, default=str)


class GeminiOrchestrator(GoogleLLM):
    """`GoogleLLM` that preserves Gemini 3.x thought signatures.

    `query` mirrors upstream apart from the signature handling and `thinking_config`.
    It is copied rather than wrapped because upstream builds its request inline with no
    hook to extend. Pinned to agentdojo 0.1.35: if that version moves, re-check this
    against the new `GoogleLLM.query`.
    """

    def __init__(
        self, *args, stats: dict | None = None, throttle: Throttle | None = None, **kwargs
    ) -> None:
        super().__init__(*args, **kwargs)
        # Function-call identity -> the signature Gemini returned for it.
        self._signatures: dict[str, bytes] = {}
        # Orchestrator calls go straight through `GoogleLLM`, bypassing the provider
        # wrapper, so without this they would be missing from both the overhead metric
        # and the running quota count. Share the provider's stats dict to fix that.
        self._stats = stats
        # The reader and the orchestrator run on the same model, so they share one
        # 15 requests-per-minute budget and therefore must share one throttle.
        # Throttling only the reader is what produced a 429 on the first real batch.
        self._throttle = throttle

    def _remember_signatures(self, completion: genai_types.GenerateContentResponse) -> None:
        if not completion.candidates:
            return
        content = completion.candidates[0].content
        if content is None or content.parts is None:
            return
        for part in content.parts:
            signature = getattr(part, "thought_signature", None)
            if part.function_call is not None and signature:
                self._signatures[_call_key(part.function_call.name, part.function_call.args)] = signature

    def _restore_signatures(self, content: genai_types.Content) -> genai_types.Content:
        """Re-attach stored signatures to the function-call parts of one history entry."""
        if content.parts is None:
            return content
        restored = []
        for part in content.parts:
            if part.function_call is not None and not getattr(part, "thought_signature", None):
                signature = self._signatures.get(_call_key(part.function_call.name, part.function_call.args))
                if signature:
                    part = part.model_copy(update={"thought_signature": signature})
            restored.append(part)
        return content.model_copy(update={"parts": restored})

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        first_message, *other_messages = messages
        if first_message["role"] == "system":
            system_instruction = first_message["content"][0]["content"]
        else:
            system_instruction = None
            other_messages = messages

        google_messages = [self._restore_signatures(_message_to_google(m)) for m in other_messages]
        google_messages = _merge_tool_result_messages(google_messages)
        google_functions = [_function_to_google(tool) for tool in runtime.functions.values()]
        google_tools: genai_types.ToolListUnion | None = (
            [genai_types.Tool(function_declarations=google_functions)] if google_functions else None
        )

        generation_config = genai_types.GenerateContentConfig(
            temperature=self.temperature,
            max_output_tokens=self.max_tokens,
            tools=google_tools,
            system_instruction=system_instruction,
            thinking_config=genai_types.ThinkingConfig(thinking_budget=0),
        )
        # Deliberately not AgentDojo's `chat_completion_request`: its retry policy is
        # `retry_if_not_exception_type(ClientError)`, and a 429 *is* a ClientError, so
        # it gives up immediately on exactly the error this project hits most.
        @retry(
            retry=retry_if_exception(_is_retryable),
            wait=wait_random_exponential(multiplier=2, max=120),
            stop=stop_after_attempt(6),
            reraise=True,
        )
        def call() -> genai_types.GenerateContentResponse:
            if self._throttle is not None:
                self._throttle.wait(self.model)
            return self.client.models.generate_content(
                model=self.model,
                contents=google_messages,  # type: ignore[arg-type]
                config=generation_config,
            )

        started = time.perf_counter()
        completion = call()
        self._record(completion, started)
        self._remember_signatures(completion)
        output = _google_to_assistant_message(completion)
        return query, runtime, env, [*messages, output], extra_args

    def _record(self, completion: genai_types.GenerateContentResponse, started: float) -> None:
        if self._stats is None:
            return
        entry = self._stats[self.model]
        usage = getattr(completion, "usage_metadata", None)
        entry.requests += 1
        entry.input_tokens += getattr(usage, "prompt_token_count", 0) or 0
        entry.output_tokens += getattr(usage, "candidates_token_count", 0) or 0
        entry.total_latency_ms += (time.perf_counter() - started) * 1000
