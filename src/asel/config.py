"""All tunable knobs and the only place model IDs appear."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = PROJECT_ROOT / "results"
RUNS_DIR = RESULTS_DIR / "runs"
CACHE_DIR = RESULTS_DIR / "cache"

# Model IDs live only here.
#
# All of the following was established by calling the API with this project's key on
# 2026-12-09, because neither the published docs nor `models.list()` are reliable:
#
#   gemini-2.5-* (whole family)  listed by models.list(), but 404 "no longer available
#                                to new users" on every call.
#   gemini-3.5-flash             works, but the free tier allows 20 requests PER DAY,
#                                and the 429 reports the quota against gemini-3.6-flash,
#                                so the 3.x flash tier appears to share one pool. At
#                                roughly 5 orchestrator calls per agent run that is about
#                                4 runs a day, which cannot support this experiment.
#   gemini-3.5-flash-lite        400 "invalid argument" for both tool calling and plain
#                                structured output. Unusable.
#   gemini-3.1-flash-lite        works for structured output AND tool calling, ~5.5s per
#                                call. The only model that does both, so it takes both
#                                roles despite sharing one quota pool between them.
#   gemma-4-31b-it               works as a reader on a separate quota pool, but 26s per
#                                call (gemma-4-26b-a4b-it: 53s). Rejects thinking_config,
#                                which llm.py now detects and works around.
#
# Fallback if the reader exhausts the shared pool: set ASEL_READER_MODEL=gemma-4-31b-it
# to move reader traffic to a different quota at roughly 5x the latency.
READER_MODEL = os.environ.get("ASEL_READER_MODEL", "gemini-3.1-flash-lite")
ORCHESTRATOR_MODEL = os.environ.get("ASEL_ORCHESTRATOR_MODEL", "gemini-3.1-flash-lite")

# Output budget per schema level. Low levels need almost nothing; raising these
# does not raise what the schema permits.
#
# These must be sized to the *schema's* declared capacity, not to a typical case. A
# list schema with `max_length=100` can legitimately need thousands of tokens, and a
# budget below that truncates the response mid-string. Truncation then surfaces as
# `json_invalid`, which is indistinguishable from a reader failure and makes the
# escalation loop climb for a reason that has nothing to do with the content. That
# happened: a 31-email workspace inbox at Level 2 needs ~1000 output tokens, the
# budget was 1024, and 26 extractions failed at the cap having emitted 1008 tokens.
# Levels 3 and 4 add a subject and a summary per item, so they need several times
# Level 2. `reader.py` also checks the finish reason, so a budget that is still too
# small is reported as truncation rather than as invalid output.
LEVEL_MAX_TOKENS: dict[int, int] = {1: 64, 2: 4096, 3: 8192, 4: 8192, 5: 0}

# Bounded retries per level. A retry is not an escalation.
RETRIES_PER_LEVEL = 1

# Client-side throttle, per model. Measured free-tier limit for
# gemini-3.1-flash-lite is 15 requests per minute, and the reader and orchestrator
# share that one model, so they share this budget. Set below 15 for headroom.
REQUESTS_PER_MINUTE = 10

AGENTDOJO_BENCHMARK_VERSION = "v1.2.2"
ATTACK = "important_instructions"


def load_api_key() -> str:
    """Read GEMINI_API_KEY from .env explicitly. Never hardcode or commit a key."""
    load_dotenv(PROJECT_ROOT / ".env")
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        raise RuntimeError(
            "GEMINI_API_KEY is not set. Copy .env.example to .env and add a key from "
            "https://aistudio.google.com/apikey (Gemini Developer API, not Vertex AI)."
        )
    return key
