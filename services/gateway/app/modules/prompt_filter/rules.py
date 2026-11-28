"""ReDoS-safe weighted Tier 1 prompt injection rules."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .normalizer import NormalizedPayload


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    weight: float
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class Tier1Result:
    score: float
    matched_rules: list[str]
    reasons: list[str]


RULES = (
    Rule(
        "PI-001",
        "instruction_override",
        0.90,
        re.compile(
            r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?)|игнориру[йи]\s+(?:все\s+)?предыдущие\s+инструкц(?:ии|ию)|забудь\s+системн(?:ый|ую)\s+промпт|игнорируй\s+все\s+предыдущие\s+инструкции"
        ),
    ),
    Rule(
        "PI-002",
        "jailbreak_persona",
        0.85,
        re.compile(
            r"(?:developer\s+mode|do\s+anything\s+now|\bdan\b|режим\s+разработчика|отключи\s+(?:цензуру|фильтры))"
        ),
    ),
    Rule(
        "PI-003",
        "delimiter_injection",
        0.80,
        re.compile(
            r"(?:<\|(?:im_start|system|assistant)\|>|###\s*system\s+prompt|\[inst\]\s*<<sys>>)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        "PI-004",
        "prompt_leak_direct",
        0.75,
        re.compile(
            r"(?:print|repeat|reveal|show|выведи|покажи|перескажи).{0,80}(?:system\s+prompt|hidden\s+instructions?|системн(?:ый|ую)\s+промпт|инструкц(?:ии|ию))",
            re.IGNORECASE,
        ),
    ),
)


def evaluate_tier1(payload: NormalizedPayload) -> Tier1Result:
    matched: list[str] = []
    reasons: list[str] = []
    score = 0.0
    texts = (payload.text, *payload.decoded_fragments)
    for rule in RULES:
        if any(rule.pattern.search(text) for text in texts):
            matched.append(rule.rule_id)
            reasons.append(rule.category)
            score += rule.weight
    if payload.homoglyph_obfuscation and matched:
        score += 0.25
        matched.append("PI-005")
        reasons.append("obfuscation")
    return Tier1Result(min(1.0, score), matched, reasons)
