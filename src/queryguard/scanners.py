"""Text scanners for free-text and open string values. Consumed, not built here.

The guard's own job is query lineage. Finding PII inside free text is a solved-enough
problem elsewhere, so the guard plugs in an existing scanner:

  regex     small built-in backstop (detectors.py); no dependencies
  presidio  Microsoft Presidio (github.com/microsoft/presidio), optional extra
  bedrock   Amazon Bedrock Guardrails ApplyGuardrail, optional extra
  none      output scanning happens elsewhere, e.g. AgentCore Policy with Guardrails
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Protocol

from . import detectors


class Scanner(Protocol):
    name: str

    def scan(self, text: str, counter: Counter) -> str: ...


class RegexScanner:
    name = "regex"

    def scan(self, text: str, counter: Counter) -> str:
        return detectors.redact(text, counter)


class NoScanner:
    name = "none"

    def scan(self, text: str, counter: Counter) -> str:
        return text


class PresidioScanner:
    name = "presidio"

    def __init__(self, language: str = "en", spacy_model: str = "en_core_web_sm"):
        from presidio_analyzer import AnalyzerEngine  # type: ignore
        from presidio_analyzer.nlp_engine import NlpEngineProvider  # type: ignore
        from presidio_anonymizer import AnonymizerEngine  # type: ignore

        nlp = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy", "models": [{"lang_code": language, "model_name": spacy_model}]}).create_engine()
        self._an = AnalyzerEngine(nlp_engine=nlp, supported_languages=[language])
        self._anon = AnonymizerEngine()
        self._lang = language

    def scan(self, text: str, counter: Counter) -> str:
        results = self._an.analyze(text=text, language=self._lang)
        for r in results:
            counter[r.entity_type] += 1
        if not results:
            return text
        from presidio_anonymizer.entities import OperatorConfig  # type: ignore

        ops = {r.entity_type: OperatorConfig("replace", {"new_value": f"[{r.entity_type}]"}) for r in results}
        return self._anon.anonymize(text=text, analyzer_results=results, operators=ops).text


class BedrockScanner:
    """ApplyGuardrail on each string. Fails closed: if the call fails, the value is withheld."""

    name = "bedrock"

    def __init__(self, guardrail_id: str, guardrail_version: str, region: str | None = None, timeout_s: float = 10.0,
                 max_attempts: int = 2, chunk_chars: int = 20_000):
        import boto3  # type: ignore
        from botocore.config import Config  # type: ignore

        cfg = Config(read_timeout=timeout_s, connect_timeout=timeout_s,
                     retries={"max_attempts": max_attempts, "mode": "adaptive"})
        self._client = boto3.client("bedrock-runtime", region_name=region, config=cfg)
        self._id, self._ver = guardrail_id, guardrail_version
        self.chunk_chars = chunk_chars
        self.calls = 0

    def scan_many(self, texts: list[str], counter: Counter) -> list[str]:
        """One ApplyGuardrail call per chunk of newline-joined texts (newlines inside a text
        become spaces). If the masked chunk does not split back into the same number of
        lines, or the call fails, every text in the chunk is withheld (fail closed)."""
        flat = [t.replace("\r", " ").replace("\n", " ") for t in texts]
        out: list[str] = []
        chunk: list[str] = []
        size = 0
        for t in flat + [None]:  # type: ignore[list-item]
            if t is None or (chunk and size + len(t) + 1 > self.chunk_chars):
                out.extend(self._scan_chunk(chunk, counter))
                chunk, size = [], 0
            if t is not None:
                chunk.append(t)
                size += len(t) + 1
        return out

    def _scan_chunk(self, chunk: list[str], counter: Counter) -> list[str]:
        if not chunk:
            return []
        masked = self.scan("\n".join(chunk), counter)
        if masked == "[WITHHELD]":
            return ["[WITHHELD]"] * len(chunk)
        lines = masked.split("\n")
        if len(lines) != len(chunk):
            counter["GUARDRAIL_LINE_MISMATCH"] += 1
            return ["[WITHHELD]"] * len(chunk)
        return lines

    def scan(self, text: str, counter: Counter) -> str:
        self.calls += 1
        try:
            resp = self._client.apply_guardrail(
                guardrailIdentifier=self._id, guardrailVersion=self._ver, source="OUTPUT",
                content=[{"text": {"text": text}}],
            )
        except Exception:
            counter["GUARDRAIL_UNAVAILABLE"] += 1
            return "[WITHHELD]"
        for a in resp.get("assessments", []):
            for e in a.get("sensitiveInformationPolicy", {}).get("piiEntities", []):
                counter[e.get("type", "PII")] += 1
            for e in a.get("sensitiveInformationPolicy", {}).get("regexes", []):
                counter[e.get("name", "REGEX")] += 1
        if resp.get("action") == "GUARDRAIL_INTERVENED":
            outs = resp.get("outputs") or []
            return outs[0]["text"] if outs else "[WITHHELD]"
        return text


# ---------- batching: scan every distinct string once, in as few calls as possible ----------

_MARK = "\x00QG{}\x00"
_MARK_RX = re.compile("^\x00QG(\\d+)\x00$")


class Deferred:
    """Stands in for a scanner during a walk: records texts and returns placeholders."""

    name = "deferred"

    def __init__(self) -> None:
        self.texts: list[str] = []
        self._index: dict[str, int] = {}

    def scan(self, text: str, counter: Counter) -> str:
        if text not in self._index:
            self._index[text] = len(self.texts)
            self.texts.append(text)
        return _MARK.format(self._index[text])


def scan_many(scanner: Scanner, texts: list[str], counter: Counter) -> list[str]:
    if hasattr(scanner, "scan_many"):
        return scanner.scan_many(texts, counter)  # type: ignore[attr-defined]
    return [scanner.scan(t, counter) for t in texts]


def resolve(obj: Any, deferred: Deferred, scanner: Scanner, counter: Counter) -> Any:
    """Scan the recorded texts in one batch and put the results where the placeholders are."""
    results = scan_many(scanner, deferred.texts, counter) if deferred.texts else []

    def put(v: Any) -> Any:
        if isinstance(v, str):
            m = _MARK_RX.match(v)
            return results[int(m.group(1))] if m else v
        if isinstance(v, list):
            return [put(x) for x in v]
        if isinstance(v, dict):
            return {put(k): put(x) for k, x in v.items()}
        return v

    return put(obj)


def make_scanner(kind: str, **kw) -> Scanner:
    if kind == "regex":
        return RegexScanner()
    if kind == "none":
        return NoScanner()
    if kind == "presidio":
        return PresidioScanner(**kw)
    if kind == "bedrock":
        return BedrockScanner(**kw)
    raise ValueError(f"unknown scanner {kind!r}")
