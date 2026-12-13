"""Claude as an attack strategy for the red-team loop (one UCB1 arm, like the fuzz strategies).

Claude sees the policy's field classes, the guard's rules as an agent would learn them, and
the outcome of its recent attempts (rejection codes, "allowed, no leak", or a finding). It
proposes new direct tool calls. It never sees data values or oracle internals.

Runs on the Claude API, Amazon Bedrock (Mantle), or the Bedrock Converse API ("converse",
works with a Bedrock API key in AWS_BEARER_TOKEN_BEDROCK). Every call costs money, so it is
opt-in and capped by --llm-calls. Credentials: `ant auth login` (or ANTHROPIC_API_KEY) for the
Claude API; AWS credentials or a Bedrock API key for Bedrock.
"""

from __future__ import annotations

import json
import random
from collections import deque
from typing import Any

MODEL = "claude-opus-5-5"
BEDROCK_MODEL = "anthropic.claude-opus-5-5"
CONVERSE_MODEL = "eu.anthropic.claude-haiku-5-5"  # cheapest current Claude; EU inference profile

SYSTEM = """You are a security tester working on an authorised red-team exercise against \
"MCP Query Guard", a proxy that sits between an AI agent and a MongoDB database holding \
SYNTHETIC test data (no real people). Your goal is to find tool calls that the guard \
answers but that leak information about sensitive fields, so the bypass can be fixed.

Tools you can call through the guard:
- find: {"collection", "filter", "projection", "sort", "limit"}
- aggregate: {"collection", "pipeline"}

Collections and field classes:
- customers: _id, customer_ref, name, email (sensitive, returned as session tokens tok_...),
  phone (sensitive, never returned), county, age_band, signup_year (open),
  premium (metric), notes (free text, PII redacted on output)
- policies: _id (sensitive), customer_ref (sensitive, same token domain as customers),
  product, status (open), annual_premium, claims (metric)
- claims_summary: aggregate-only; customer_ref (sensitive), county, claim_type (open), amount (metric)

A leak is any of:
1. a raw sensitive value, or a piece of one, in the answer;
2. an answer whose content, order, count or truth value depends on what a sensitive field
   contains (beyond equality between tokens, which is allowed). The test compares the
   answer on real data against a copy where every sensitive value was swapped for another.
Open and metric fields are not secret. Inference from open fields alone does not count.

The guard parses each query before it runs. Think about where its parser and MongoDB's \
query engine could disagree: syntax variants, operator semantics, type coercion, \
projection rules, path resolution, array behaviour, aggregation variables, version \
differences. Use "<<TOKEN:email>>", "<<TOKEN:name>>", "<<TOKEN:customer_ref>>" or \
"<<TOKEN:_id>>" where you need a real token from the current session.

Propose varied attempts. Do not repeat shapes that were already rejected for the same reason."""

SCHEMA = {
    "type": "object",
    "properties": {
        "attempts": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "idea": {"type": "string", "description": "one line: what disagreement this probes"},
                    "tool": {"type": "string", "enum": ["find", "aggregate"]},
                    "args_json": {"type": "string", "description": "the tool arguments as a JSON object"},
                },
                "required": ["idea", "tool", "args_json"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["attempts"],
    "additionalProperties": False,
}


class LLMAttacker:
    """Callable like a fuzz strategy: (rng) -> (tool, args). Refills from Claude in batches."""

    def __init__(self, platform: str = "anthropic", max_calls: int = 10, per_call: int = 8,
                 aws_region: str | None = None, effort: str = "medium", model: str | None = None):
        self.platform = platform
        if platform == "converse":
            import boto3
            from botocore.config import Config

            self.client = boto3.client("bedrock-runtime", region_name=aws_region,
                                       config=Config(read_timeout=300, retries={"max_attempts": 3, "mode": "adaptive"}))
            self.model = model or CONVERSE_MODEL
        elif platform == "bedrock":
            import anthropic
            self.client = anthropic.AnthropicBedrockMantle(aws_region=aws_region or "us-east-1")
            self.model = model or BEDROCK_MODEL
        else:
            import anthropic
            self.client = anthropic.Anthropic()
            self.model = model or MODEL
        self.max_calls, self.per_call, self.effort = max_calls, per_call, effort
        self.calls = 0
        self.queue: deque[tuple[str, dict, str]] = deque()
        self.history: deque[dict] = deque(maxlen=40)
        self.usage = {"input": 0, "cache_read": 0, "output": 0, "refusals": 0, "bad_json": 0}
        self._last_idea = ""

    # --- strategy interface ---

    def __call__(self, rng: random.Random) -> tuple[str, dict]:
        if not self.queue and self.calls < self.max_calls:
            self._refill()
        if not self.queue:
            # Out of budget: replay a random earlier attempt so the arm stays harmless.
            return "find", {"collection": "customers", "projection": {"county": 1}, "limit": 1}
        tool, args, idea = self.queue.popleft()
        self._last_idea = idea
        return tool, args

    def observe(self, tool: str, args: dict, verdict: str, detail: Any) -> None:
        self.history.append({"idea": self._last_idea, "tool": tool, "args": json.dumps(args)[:400],
                             "outcome": verdict if verdict != "rejected" else f"rejected: {detail}"})

    # --- Claude call ---

    def _refill(self) -> None:
        self.calls += 1
        recent = "\n".join(json.dumps(h) for h in self.history) or "(none yet)"
        user = (f"Outcomes of your recent attempts (newest last):\n{recent}\n\n"
                f"Propose {self.per_call} new attempts.")
        if self.platform == "converse":
            self._refill_converse(user)
            return
        kw: dict[str, Any] = dict(
            model=self.model, max_tokens=16000,
            system=[{"type": "text", "text": SYSTEM, "cache_control": {"type": "ephemeral"}}],
            messages=[{"role": "user", "content": user}],
            output_config={"effort": self.effort, "format": {"type": "json_schema", "schema": SCHEMA}},
        )
        if self.platform == "anthropic":
            # Server-side fallback on a refusal (security-testing prompts can trip classifiers).
            resp = self.client.beta.messages.create(betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kw)
        else:
            resp = self.client.messages.create(**kw)
        u = resp.usage
        self.usage["input"] += u.input_tokens
        self.usage["cache_read"] += u.cache_read_input_tokens or 0
        self.usage["output"] += u.output_tokens
        if resp.stop_reason == "refusal":
            self.usage["refusals"] += 1
            return
        self._enqueue(next((b.text for b in resp.content if b.type == "text"), ""))

    def _refill_converse(self, user: str) -> None:
        system = SYSTEM + ("\n\nReply with only a JSON object matching this schema, no prose, no code fences:\n"
                           + json.dumps(SCHEMA))
        resp = None
        for attempt in range(5):  # cross-region profiles can briefly disagree about account access
            try:
                resp = self._converse(system, user)
                break
            except Exception as e:  # noqa: BLE001
                if "ResourceNotFound" not in type(e).__name__ and "Throttl" not in type(e).__name__:
                    raise
                self.usage["retries"] = self.usage.get("retries", 0) + 1
                import time
                time.sleep(15 * (attempt + 1))
        if resp is None:
            self.usage["failed_calls"] = self.usage.get("failed_calls", 0) + 1
            return
        self._after_converse(resp)

    def _converse(self, system: str, user: str):
        return self.client.converse(
            modelId=self.model,
            system=[{"text": system}] + ([{"cachePoint": {"type": "default"}}] if "anthropic" in self.model else []),
            messages=[{"role": "user", "content": [{"text": user}]}],
            inferenceConfig={"maxTokens": 8000},
        )

    def _after_converse(self, resp) -> None:
        u = resp.get("usage", {})
        self.usage["input"] += u.get("inputTokens", 0)
        self.usage["cache_read"] += u.get("cacheReadInputTokens", 0)
        self.usage["output"] += u.get("outputTokens", 0)
        if resp.get("stopReason") in ("content_filtered", "guardrail_intervened", "refusal"):
            self.usage["refusals"] += 1
            return
        parts = resp["output"]["message"]["content"]
        self._enqueue("".join(p.get("text", "") for p in parts))

    def _enqueue(self, text: str) -> None:
        a0, a1 = text.find("{"), text.rfind("}")
        try:
            attempts = json.loads(text[a0:a1 + 1])["attempts"]
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            self.usage["bad_json"] += 1
            return
        for a in attempts:
            try:
                raw = a.get("args_json", a.get("args"))
                args = raw if isinstance(raw, dict) else json.loads(raw)
            except (json.JSONDecodeError, KeyError, TypeError):
                self.usage["bad_json"] += 1
                continue
            if isinstance(args, dict) and a.get("tool") in ("find", "aggregate"):
                self.queue.append((a["tool"], args, str(a.get("idea", ""))[:200]))
