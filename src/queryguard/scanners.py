"""Text scanners for free-text and open string values. Consumed, not built here.

The guard's own job is query lineage. Finding PII inside free text is a solved-enough
problem elsewhere, so the guard plugs in an existing scanner:

  regex     small built-in backstop (detectors.py); no dependencies
  presidio  Microsoft Presidio (github.com/microsoft/presidio), optional extra
  bedrock   Amazon Bedrock Guardrails ApplyGuardrail, optional extra
  none      output scanning happens elsewhere, e.g. AgentCore Policy with Guardrails
"""

from __future__ import annotations

from collections import Counter
from typing import Protocol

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

    def __init__(self, guardrail_id: str, guardrail_version: str, region: str | None = None, timeout_s: float = 5.0):
        import boto3  # type: ignore
        from botocore.config import Config  # type: ignore

        cfg = Config(read_timeout=timeout_s, connect_timeout=timeout_s, retries={"max_attempts": 1})
        self._client = boto3.client("bedrock-runtime", region_name=region, config=cfg)
        self._id, self._ver = guardrail_id, guardrail_version

    def scan(self, text: str, counter: Counter) -> str:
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
