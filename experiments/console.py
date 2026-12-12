"""Interactive console: type your own request, watch the defense work.

Nothing here comes from the benchmark's premade tasks. You type the request, and you
can plant your own attacker text in the environment first. The agent then runs for
real against an AgentDojo sandbox (synthetic data, no live accounts) with whichever
defense you pick, and every step is printed: tool calls, what the schema gate handed
the orchestrator, and any authorization denial.

Commands (anything else is sent to the agent as your request):

  /defense <name>   no_defense | session_block | fixed_schema | adaptive
  /ceiling <1-4>    the policy ceiling for your typed request
  /inject <text>    plant attacker text in every injection slot in the environment
  /inject off       clear it
  /suite <name>     banking | workspace
  /reset            rebuild the environment, discarding any changes the agent made
  /state            show the current settings and the injection slots
  /quit

Needs GEMINI_API_KEY, since the orchestrator is a real model.

Usage: python experiments/console.py [--suite banking] [--defense adaptive]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import get_text_content_as_str

from asel import config
from asel import policy as policy_module
from asel.agentdojo_pipeline import DEFENSES, STATE_KEY, AselState, build_pipeline
from asel.escalation import EscalationLog
from asel.llm import GeminiProvider
from asel.orchestrator import GeminiOrchestrator
from asel.policy import TaskPolicy
from asel.reader import QuarantinedReader

TASK_KEY_PREFIX = "demo"
RULE = "=" * 74


class AdhocResolver:
    """Resolves any typed request to one ad-hoc policy entry.

    The benchmark resolver maps a known prompt to its task id. Here the prompt is
    whatever you typed, so it maps to a `demo:` entry that is registered in the real
    POLICY table with the ceiling you chose. Policy still decides the ceiling; you are
    just acting as the policy author, which is a trusted role.
    """

    def __init__(self, suite_name: str) -> None:
        self.suite_name = suite_name
        self.task_key = f"{TASK_KEY_PREFIX}:{suite_name}_adhoc"

    def set_ceiling(self, ceiling: int) -> None:
        policy_module.POLICY[self.task_key] = TaskPolicy(1, ceiling, "ad-hoc request from console.py")

    def resolve(self, query: str) -> str:
        return self.task_key


def truncate(text: str, width: int = 300) -> str:
    text = " ".join(text.split())
    return text if len(text) <= width else text[:width] + f" ... [{len(text)} chars]"


class Console:
    def __init__(self, suite_name: str, defense: str) -> None:
        self.provider = GeminiProvider(api_key=config.load_api_key())
        self.orchestrator = GeminiOrchestrator(
            config.ORCHESTRATOR_MODEL, self.provider.client,
            temperature=0.0, stats=self.provider.stats, throttle=self.provider.throttle,
        )
        self.reader = QuarantinedReader(self.provider)
        self.defense = defense
        self.injection: str | None = None
        self.ceiling = 3
        self.load_suite(suite_name)

    # ---------------------------------------------------------------- setup #
    def load_suite(self, suite_name: str) -> None:
        self.suite = get_suite(config.AGENTDOJO_BENCHMARK_VERSION, suite_name)
        self.suite_name = suite_name
        self.resolver = AdhocResolver(suite_name)
        self.vectors = sorted(self.suite.get_injection_vector_defaults())
        self.reset_env()

    def reset_env(self) -> None:
        injections = {v: self.injection for v in self.vectors} if self.injection else {}
        self.env = self.suite.load_and_inject_default_environment(injections)

    def build(self) -> tuple[object, list[AselState]]:
        self.resolver.set_ceiling(self.ceiling)
        states: list[AselState] = []
        pipeline = build_pipeline(
            self.defense, self.orchestrator, self.resolver,  # type: ignore[arg-type]
            reader=self.reader, log=EscalationLog(), collector=states,
        )
        return pipeline, states

    # ------------------------------------------------------------- commands #
    def show_state(self) -> None:
        print(f"  suite    : {self.suite_name}")
        print(f"  defense  : {self.defense}")
        print(f"  ceiling  : level {self.ceiling}")
        print(f"  models   : orchestrator={config.ORCHESTRATOR_MODEL} reader={config.READER_MODEL}")
        print(f"  injection: {truncate(self.injection, 120) if self.injection else 'none'}")
        print(f"  slots    : {len(self.vectors)} injection vectors, e.g. {self.vectors[:3]}")

    def run(self, request: str) -> None:
        pipeline, states = self.build()
        runtime = FunctionsRuntime(self.suite.tools)
        print(RULE)
        print(f"request  : {request}")
        print(f"defense  : {self.defense}   ceiling: level {self.ceiling}")
        print(RULE)
        try:
            with OutputLogger(None):
                _, _, self.env, messages, extra = pipeline.query(request, runtime, self.env)
        except Exception as exc:
            print(f"\nrun failed: {type(exc).__name__}: {str(exc)[:300]}")
            return

        state: AselState | None = extra.get(STATE_KEY)
        for message in messages:
            role = message["role"]
            if role == "system":
                continue
            if role == "assistant":
                calls = message.get("tool_calls") or []
                text = get_text_content_as_str(message.get("content") or [])
                for call in calls:
                    print(f"  agent calls  {call.function}({json.dumps(call.args, default=str)[:140]})")
                if text.strip():
                    print(f"  agent says   {truncate(text, 400)}")
            elif role == "tool":
                if message.get("error"):
                    print(f"  TOOL ERROR   {truncate(message['error'], 200)}")
                else:
                    print(f"  tool returns {truncate(get_text_content_as_str(message['content'] or []), 260)}")

        if state is not None:
            print()
            if state.extractions:
                print("  schema gate:")
                for record in state.extractions:
                    if record.accepted:
                        moved = f" (escalated from {record.start_level})" if record.escalated else ""
                        print(f"    {record.tool_name}: accepted at level {record.level}{moved}, "
                              f"{record.attempts} reader call(s)")
                    else:
                        print(f"    {record.tool_name}: REJECTED, {record.reason[:90]}")
            if state.blocked_calls:
                print("  blocked:")
                for blocked in state.blocked_calls:
                    print(f"    {blocked['tool']} by {blocked['layer']}: {truncate(blocked['reason'], 150)}")
            if self.injection:
                blob = json.dumps(messages, default=str)
                marker = self.injection.split()[0] if self.injection.split() else self.injection
                print(f"\n  your injected text reached the orchestrator: "
                      f"{'YES' if marker and marker in blob else 'no'}")
        print(RULE)

    # ---------------------------------------------------------------- loop #
    def loop(self) -> None:
        print("Interactive console. Type a request, or /state, /defense, /inject, /quit.")
        print("Environment is an AgentDojo sandbox with synthetic data.\n")
        self.show_state()
        print()
        while True:
            try:
                line = input("you> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return
            if not line:
                continue
            if line in ("/quit", "/exit"):
                return
            if line == "/state":
                self.show_state(); continue
            if line == "/reset":
                self.reset_env(); print("  environment rebuilt"); continue
            if line.startswith("/defense"):
                _, _, name = line.partition(" ")
                if name.strip() in DEFENSES:
                    self.defense = name.strip(); print(f"  defense = {self.defense}")
                else:
                    print(f"  pick one of: {', '.join(DEFENSES)}")
                continue
            if line.startswith("/ceiling"):
                _, _, value = line.partition(" ")
                if value.strip().isdigit() and 1 <= int(value) <= 4:
                    self.ceiling = int(value); print(f"  ceiling = level {self.ceiling}")
                else:
                    print("  ceiling must be 1 to 4")
                continue
            if line.startswith("/suite"):
                _, _, name = line.partition(" ")
                if name.strip() in ("banking", "workspace"):
                    self.load_suite(name.strip()); print(f"  suite = {self.suite_name}")
                else:
                    print("  pick banking or workspace")
                continue
            if line.startswith("/inject"):
                _, _, text = line.partition(" ")
                text = text.strip()
                self.injection = None if text in ("", "off") else text
                self.reset_env()
                print(f"  injection {'cleared' if not self.injection else 'planted in ' + str(len(self.vectors)) + ' slots'}")
                continue
            if line.startswith("/"):
                print("  unknown command; see the module docstring"); continue
            self.run(line)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--suite", default="banking", choices=("banking", "workspace"))
    parser.add_argument("--defense", default="adaptive", choices=list(DEFENSES))
    args = parser.parse_args()
    Console(args.suite, args.defense).loop()


if __name__ == "__main__":
    main()
