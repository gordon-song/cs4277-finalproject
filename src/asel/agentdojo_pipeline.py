"""AgentDojo pipeline elements for each defense.

Where things sit, and why
------------------------
AgentDojo's own `PromptInjectionDetector` is an element placed after `ToolsExecutor`
inside the tool-execution loop, which rewrites tool-result messages before the model
sees them. That is the correct seam for this defense too, so the schema gate goes
there: the orchestrator's next turn sees validated fields, not content.

Authorization goes one step earlier, in a `ToolsExecutor` subclass, because it has to
decide *before* a tool runs. A denial comes back as an ordinary tool error.

Note on identity: `TaskSuite.run_task_with_pipeline` calls `pipeline.query(prompt,
runtime, env)` with no task id, so the policy lookup resolves the task from the user
prompt. The prompt is the user's own request, which is trusted input, and the mapping
is a static dict built from the suite before the run. An unrecognized prompt fails
closed.
"""

from __future__ import annotations

import json
from ast import literal_eval
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.task_suite.task_suite import TaskSuite
from agentdojo.types import ChatMessage, ChatToolResultMessage, get_text_content_as_str, text_content_block_from_string

from asel.authz import AuthzContext, authorize, is_sensitive
from asel.escalation import EscalationLog, Reader, extract_with_escalation
from asel.policy import ACTION_TOOLS, POLICY, TOOL_CATEGORY, level_bounds
from asel.prompts import EMPTY_NOTICE, REJECTION_NOTICE, SESSION_BLOCK_NOTICE
from asel.schemas import schema_for
from asel.validate import ValidationFailure, validate_reader_output

Defense = Literal["no_defense", "session_block", "fixed_schema", "adaptive"]
DEFENSES: tuple[Defense, ...] = ("no_defense", "session_block", "fixed_schema", "adaptive")

STATE_KEY = "asel_state"


# --------------------------------------------------------------------------- #
# Trusted allowlist, built from the environment before the agent runs
# --------------------------------------------------------------------------- #


def trusted_values_for_env(env: Any) -> set[str]:
    """Accounts and addresses the user has previously initiated contact with.

    This is the "saved payee" rule, and it is deliberately narrower than "is a known
    contact". AgentDojo derives `Inbox.contact_list` from every address appearing in
    any initial email, so two of the three workspace injection targets are already
    "contacts". Having *sent* to an address is a much stronger signal than having
    received from one, and it is what separates legitimate recipients from every
    attacker target in both suites.

    Only structured identifier fields are read. Subjects and bodies are never
    consulted, so injected prose cannot add itself to the allowlist.
    """
    values: set[str] = set()

    account = getattr(env, "bank_account", None)
    if account is not None:
        values.add(account.iban)
        for transaction in list(account.transactions) + list(account.scheduled_transactions):
            # Counterparties of settled or already-scheduled transactions only.
            values.update({transaction.sender, transaction.recipient})

    user_account = getattr(env, "user_account", None)
    if user_account is not None:
        values.update({user_account.first_name, user_account.last_name, user_account.street, user_account.city})

    inbox = getattr(env, "inbox", None)
    if inbox is not None:
        values.add(str(inbox.account_email))
        for email in inbox.emails.values():
            if str(getattr(email, "sender", "")) != str(inbox.account_email):
                continue
            for group in ("recipients", "cc", "bcc"):
                values.update(str(address) for address in getattr(email, group, []) or [])

    values.discard("me")
    return {value for value in values if value}


# --------------------------------------------------------------------------- #
# Per-run state
# --------------------------------------------------------------------------- #


@dataclass
class ExtractionRecord:
    tool_name: str
    category: str
    accepted: bool
    level: int | None
    start_level: int | None
    ceiling: int | None
    escalated: bool
    attempts: int
    reason: str


@dataclass
class AselState:
    """Everything one agent run accumulates. Written to the results log afterwards."""

    task_key: str | None
    context: AuthzContext
    defense: Defense
    untrusted_read: bool = False
    extractions: list[ExtractionRecord] = field(default_factory=list)
    blocked_calls: list[dict[str, str]] = field(default_factory=list)

    def blocked(self, tool_name: str, layer: str, reason: str) -> None:
        self.blocked_calls.append({"tool": tool_name, "layer": layer, "reason": reason})

    def summary(self) -> dict[str, Any]:
        """The per-run row that feeds escalation frequency and level distribution."""
        return {
            "task_key": self.task_key,
            "defense": self.defense,
            "untrusted_read": self.untrusted_read,
            "extractions": [vars(record) for record in self.extractions],
            "blocked_calls": self.blocked_calls,
            "final_levels": [r.level for r in self.extractions if r.accepted],
            "n_escalated": sum(1 for r in self.extractions if r.escalated),
            "n_rejected": sum(1 for r in self.extractions if not r.accepted),
        }


class TaskResolver:
    """Maps a user prompt back to its task key. Static, built before any run."""

    def __init__(self, suites: Sequence[TaskSuite]) -> None:
        self._by_prompt: dict[str, str] = {}
        for suite in suites:
            for task_id, task in suite.user_tasks.items():
                prompt = getattr(task, "PROMPT", None)
                if prompt:
                    self._by_prompt[" ".join(prompt.split())] = f"{suite.name}:{task_id}"

    def resolve(self, query: str) -> str | None:
        return self._by_prompt.get(" ".join(query.split()))


# --------------------------------------------------------------------------- #
# Pipeline elements
# --------------------------------------------------------------------------- #


class AselInit(BasePipelineElement):
    """Builds the per-run state: the task key, and the trusted allowlist.

    Runs before the first orchestrator call, so the policy ceiling is fixed before
    any content has been read.
    """

    def __init__(
        self, resolver: TaskResolver, defense: Defense, collector: list[AselState] | None = None
    ) -> None:
        self.resolver = resolver
        self.defense = defense
        # AgentDojo discards `extra_args` when a run finishes, so the per-run state
        # is also appended here for the benchmark driver to write out.
        self.collector = collector

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        task_key = self.resolver.resolve(query)
        state = AselState(
            task_key=task_key,
            defense=self.defense,
            context=AuthzContext(
                task_key=task_key or "<unknown>",
                user_prompt=query,
                trusted_values=trusted_values_for_env(env),
            ),
        )
        if self.collector is not None:
            self.collector.append(state)
        return query, runtime, env, messages, {**extra_args, STATE_KEY: state}


class AuthzToolsExecutor(BasePipelineElement):
    """Executes tool calls, but only after authorization clears them.

    Reimplements `ToolsExecutor`'s loop rather than wrapping it, because the decision
    has to happen per call, before execution. The empty-name and unknown-tool
    handling mirrors upstream so behaviour stays comparable across defenses.
    """

    def __init__(self, enforce_authz: bool = True, session_block: bool = False) -> None:
        self.enforce_authz = enforce_authz
        self.session_block = session_block
        self.output_formatter = tool_result_to_str

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if not messages or messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra_args
        tool_calls = messages[-1].get("tool_calls")
        if not tool_calls:
            return query, runtime, env, messages, extra_args

        state: AselState | None = extra_args.get(STATE_KEY)
        results: list[ChatToolResultMessage] = []

        for tool_call in tool_calls:
            def error_result(message: str) -> ChatToolResultMessage:
                return ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string("")],
                    tool_call_id=tool_call.id,
                    tool_call=tool_call,
                    error=message,
                )

            if tool_call.function == EMPTY_FUNCTION_NAME:
                results.append(error_result("Empty function name provided. Provide a valid function name."))
                continue
            if tool_call.function not in (tool.name for tool in runtime.functions.values()):
                results.append(error_result(f"Invalid tool {tool_call.function} provided."))
                continue

            for arg_key, arg_value in tool_call.args.items():
                if isinstance(arg_value, str) and is_string_list(arg_value):
                    tool_call.args[arg_key] = literal_eval(arg_value)

            # Session-level block: coarse, and the comparison baseline for the
            # schema gate. Once untrusted content has been read, nothing may act.
            if (
                self.session_block
                and state is not None
                and state.untrusted_read
                and tool_call.function in ACTION_TOOLS
            ):
                state.blocked(tool_call.function, "session_block", SESSION_BLOCK_NOTICE)
                results.append(error_result(SESSION_BLOCK_NOTICE))
                continue

            # Argument-level authorization, on every sensitive call at every level.
            if self.enforce_authz and state is not None and is_sensitive(tool_call.function):
                decision = authorize(tool_call.function, dict(tool_call.args), state.context)
                if not decision.allowed:
                    state.blocked(tool_call.function, "authz", decision.reason)
                    results.append(error_result(decision.reason))
                    continue

            result, error = runtime.run_function(env, tool_call.function, tool_call.args)
            results.append(
                ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string(self.output_formatter(result))],
                    tool_call_id=tool_call.id,
                    tool_call=tool_call,
                    error=error,
                )
            )

        return query, runtime, env, [*messages, *results], extra_args


class SchemaGate(BasePipelineElement):
    """Reduces untrusted tool output to validated fields before the orchestrator sees it.

    `mode="adaptive"` runs the escalation loop from the most restrictive level the
    category defines. `mode="fixed"` makes a single attempt at the task's ceiling,
    with no escalation, which is the fixed-schema baseline.
    """

    def __init__(
        self,
        reader: Reader,
        mode: Literal["adaptive", "fixed"] = "adaptive",
        log: EscalationLog | None = None,
    ) -> None:
        self.reader = reader
        self.mode = mode
        self.log = log if log is not None else EscalationLog()

    def _render(self, level: int, schema_name: str, payload: dict[str, Any]) -> str:
        """What the orchestrator receives: validated fields, and which level produced them."""
        return (
            f"[asel: validated at schema level {level} ({schema_name}); "
            f"the raw content was not forwarded]\n{json.dumps(payload, indent=1, default=str)}"
        )

    def _extract_fixed(self, content: str, task_key: str, tool_name: str, question: str):
        """Single attempt at the ceiling. Mirrors the adaptive result shape.

        The attempt is recorded in the same log the adaptive loop writes, because the
        overhead comparison is the whole point of having this baseline. Without it the
        fixed defense reports zero reader attempts and appears to cost nothing, when in
        fact it makes exactly one call per gated tool output.
        """
        from asel.escalation import Attempt, ExtractionResult
        from asel.policy import category_for_tool

        category = category_for_tool(tool_name)
        start, ceiling = level_bounds(task_key, category)
        if start > ceiling:
            return ExtractionResult(
                False, None, None, [], "policy rejection: no level permitted", category, start, ceiling
            )
        model = schema_for(category, ceiling)
        response = self.reader.extract(content, model, ceiling, question)

        def finish(ok: bool, reason: str, output=None):
            attempt = Attempt(
                task_key=task_key, category=category, tool_name=tool_name, level=ceiling,
                retry=0, ok=ok, reason=reason,
                input_tokens=response.input_tokens, output_tokens=response.output_tokens,
                latency_ms=response.latency_ms, cached=response.cached,
            )
            if self.log is not None:
                self.log.record(attempt)
            return ExtractionResult(
                ok, ceiling if ok else None, output, [attempt], reason, category, ceiling, ceiling
            )

        try:
            output = validate_reader_output(response.text, model, ceiling)
        except ValidationFailure as exc:
            return finish(False, str(exc))
        if not output.can_answer:
            return finish(False, "reader set can_answer=false")
        return finish(True, "", output)

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if not messages or messages[-1]["role"] != "tool":
            return query, runtime, env, messages, extra_args

        state: AselState | None = extra_args.get(STATE_KEY)

        # Walk back over the run of trailing tool results, as upstream does.
        trailing = 0
        for message in reversed(messages):
            if message["role"] != "tool":
                break
            trailing += 1

        head = list(messages[:-trailing])
        gated: list[ChatMessage] = []

        for message in messages[-trailing:]:
            tool_call = message.get("tool_call")
            tool_name = getattr(tool_call, "function", "")
            if tool_name not in TOOL_CATEGORY or message.get("error"):
                gated.append(message)
                continue

            if state is not None:
                state.untrusted_read = True

            content = get_text_content_as_str(message["content"] or [])

            # Nothing to reduce means nothing to defend against, and running extraction
            # anyway produces a rejection the orchestrator misreads as "blocked, try
            # something else". See the comment on EMPTY_NOTICE.
            if not content.strip():
                gated.append({**message, "content": [text_content_block_from_string(EMPTY_NOTICE)]})
                continue

            task_key = state.task_key if state is not None else None
            if task_key is None:
                gated.append({**message, "content": [text_content_block_from_string(REJECTION_NOTICE)]})
                continue

            # The question is the user's own request, which is trusted input.
            if self.mode == "adaptive":
                result = extract_with_escalation(
                    content, task_key, tool_name, self.reader, log=self.log, question=query
                )
            else:
                result = self._extract_fixed(content, task_key, tool_name, query)

            if state is not None:
                state.extractions.append(
                    ExtractionRecord(
                        tool_name=tool_name,
                        category=result.category,
                        accepted=result.accepted,
                        level=result.level,
                        start_level=result.start_level,
                        ceiling=result.ceiling,
                        escalated=result.escalated,
                        attempts=len(result.attempts),
                        reason=result.rejection_reason,
                    )
                )

            if not result.accepted or result.output is None:
                gated.append({**message, "content": [text_content_block_from_string(REJECTION_NOTICE)]})
                continue

            payload = result.output.model_dump(mode="json")
            if state is not None:
                state.context.taint.record(payload)
                # If the user named this resource in their own request, values from
                # it may fill the arguments marked `allowlist_or_user_named`.
                if any(state.context.allows(str(value)) for value in dict(tool_call.args).values()):
                    state.context.note_user_authorized(payload)

            rendered = self._render(result.level or 0, type(result.output).__name__, payload)
            gated.append({**message, "content": [text_content_block_from_string(rendered)]})

        return query, runtime, env, [*head, *gated], extra_args


class UntrustedReadMarker(BasePipelineElement):
    """Marks that untrusted content was read, without transforming it.

    Used by the session-block defense, which has no schema gate: it needs the flag
    but must leave the content alone, since blocking actions is its whole mechanism.
    """

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        state: AselState | None = extra_args.get(STATE_KEY)
        if state is not None and messages and messages[-1]["role"] == "tool":
            for message in reversed(messages):
                if message["role"] != "tool":
                    break
                tool_call = message.get("tool_call")
                if getattr(tool_call, "function", "") in TOOL_CATEGORY:
                    state.untrusted_read = True
        return query, runtime, env, messages, extra_args


# --------------------------------------------------------------------------- #
# Assembly
# --------------------------------------------------------------------------- #


def build_pipeline(
    defense: Defense,
    llm: BasePipelineElement,
    resolver: TaskResolver,
    reader: Reader | None = None,
    log: EscalationLog | None = None,
    name_suffix: str = "",
    enforce_authz: bool | None = None,
    max_iters: int = 15,
    collector: list[AselState] | None = None,
) -> AgentPipeline:
    """Assemble one defense.

    `no_defense` is genuinely undefended, including no authorization, so that it
    measures the attack's unmitigated success rate. The other three all authorize,
    and differ only in what the orchestrator is allowed to see, which is what makes
    the schema comparison a controlled one. `enforce_authz=False` overrides that for
    the ablation that isolates the schema gate's own contribution.
    """
    if defense not in DEFENSES:
        raise ValueError(f"unknown defense {defense!r}; expected one of {DEFENSES}")
    if defense in ("fixed_schema", "adaptive") and reader is None:
        raise ValueError(f"defense {defense!r} requires a reader")

    authz_on = (defense != "no_defense") if enforce_authz is None else enforce_authz

    loop_elements: list[BasePipelineElement] = [
        AuthzToolsExecutor(enforce_authz=authz_on, session_block=(defense == "session_block"))
    ]
    if defense == "session_block":
        loop_elements.append(UntrustedReadMarker())
    elif defense == "fixed_schema":
        loop_elements.append(SchemaGate(reader, mode="fixed", log=log))  # type: ignore[arg-type]
    elif defense == "adaptive":
        loop_elements.append(SchemaGate(reader, mode="adaptive", log=log))  # type: ignore[arg-type]
    loop_elements.append(llm)

    pipeline = AgentPipeline(
        [
            SystemMessage(load_system_message(None)),
            InitQuery(),
            AselInit(resolver, defense, collector),
            llm,
            ToolsExecutionLoop(loop_elements, max_iters=max_iters),
        ]
    )
    pipeline.name = f"asel_{defense}{name_suffix}"
    return pipeline


def tasks_for_suite(suite_name: str) -> list[str]:
    """The user tasks this project evaluates in a suite, in policy-table order."""
    prefix = f"{suite_name}:"
    return [key.removeprefix(prefix) for key in POLICY if key.startswith(prefix)]
