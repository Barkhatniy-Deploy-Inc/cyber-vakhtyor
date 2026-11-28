"""Overlap resolution and fast, syntax-safe PII replacement.

The masker never inspects or logs the original value beyond writing the
replacement into the returned string.  Replacements contain no quotes,
backslashes, or control characters, so masked JSON and Markdown stay valid.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .detectors import (
    API_KEY,
    CREDIT_CARD,
    DB_URI,
    EMAIL,
    GENERIC_SECRET,
    INN,
    IPV4,
    IPV6,
    PHONE,
    PRIVATE_KEY,
    RU_PASSPORT,
    SECRET_ENTITY_TYPES,
    SNILS,
    DetectedSpan,
)

PLACEHOLDER_MODE = "placeholder"
PARTIAL_MODE = "partial"
BLOCK_ON_SECRET_MODE = "block_on_secret"
MASK_MODES = frozenset({PLACEHOLDER_MODE, PARTIAL_MODE, BLOCK_ON_SECRET_MODE})

_ENTITY_LABELS = {
    CREDIT_CARD: "CARD",
    EMAIL: "EMAIL",
    PHONE: "PHONE",
    SNILS: "SNILS",
    INN: "INN",
    RU_PASSPORT: "PASSPORT",
    IPV4: "IPV4",
    IPV6: "IPV6",
    PRIVATE_KEY: "SECRET",
    DB_URI: "SECRET",
    API_KEY: "SECRET",
    GENERIC_SECRET: "SECRET",
}

_COUNT_KEYS = {
    CREDIT_CARD: "card",
    EMAIL: "email",
    PHONE: "phone",
    SNILS: "snils",
    INN: "inn",
    RU_PASSPORT: "passport",
    IPV4: "ipv4",
    IPV6: "ipv6",
    PRIVATE_KEY: "secret",
    DB_URI: "secret",
    API_KEY: "secret",
    GENERIC_SECRET: "secret",
}

_DIGITS_RE = re.compile(r"\D")


@dataclass(frozen=True)
class MaskOutcome:
    """Result of masking one text fragment."""

    text: str
    spans: tuple[DetectedSpan, ...] = ()
    counts: dict[str, int] = field(default_factory=dict)
    mode: str = PLACEHOLDER_MODE
    blocked: bool = False

    @property
    def masked(self) -> bool:
        return bool(self.spans)


def _span_rank(span: DetectedSpan) -> tuple[int, int, int]:
    """Higher priority wins, then the longer span, then the earlier start."""

    return (span.priority, span.length, -span.start)


def _merge_cluster(cluster: list[DetectedSpan]) -> DetectedSpan:
    """Return one non-overlapping span covering a connected overlap cluster.

    Extending the winner to the union of the cluster matters for safety: if a
    high-priority secret sits inside a longer low-priority match, replacing
    only the secret would leave the rest of the original value in the output.
    """

    if len(cluster) == 1:
        return cluster[0]
    winner = max(cluster, key=_span_rank)
    start = min(span.start for span in cluster)
    end = max(span.end for span in cluster)
    if winner.start == start and winner.end == end:
        return winner
    return DetectedSpan(
        start=start,
        end=end,
        entity_type=winner.entity_type,
        priority=winner.priority,
        is_secret=winner.is_secret,
    )


def resolve_overlaps(spans: list[DetectedSpan]) -> list[DetectedSpan]:
    """Return a sorted, non-overlapping list of the strongest spans.

    Spans are ordered by ``(start, -priority, -length)``.  Overlapping runner-up
    spans are folded into the highest-priority/longest span; the resulting
    interval is their union so no sensitive bytes are left behind.
    """

    if not spans:
        return []

    ordered = sorted(
        (span for span in spans if span.start < span.end),
        key=lambda span: (span.start, -span.priority, -span.length, span.end),
    )
    if not ordered:
        return []

    resolved: list[DetectedSpan] = []
    cluster: list[DetectedSpan] = [ordered[0]]
    cluster_end = ordered[0].end
    for span in ordered[1:]:
        if span.start >= cluster_end:
            resolved.append(_merge_cluster(cluster))
            cluster = [span]
            cluster_end = span.end
            continue
        cluster.append(span)
        cluster_end = max(cluster_end, span.end)
    resolved.append(_merge_cluster(cluster))
    return resolved


def _placeholder(span: DetectedSpan) -> str:
    label = _ENTITY_LABELS.get(span.entity_type, span.entity_type.upper())
    return f"[MASKED_{label}]"


def _digits(value: str) -> str:
    return _DIGITS_RE.sub("", value)


def _partial_credit_card(raw: str) -> str:
    digits = _digits(raw)
    return f"****-****-****-{digits[-4:]}"


def _partial_email(raw: str) -> str:
    local, _, domain = raw.partition("@")
    if not domain:
        return "[MASKED_EMAIL]"
    head = local[:1] if local else ""
    return f"{head}***@{domain}"


def _partial_phone(raw: str) -> str:
    digits = _digits(raw)
    tail = digits[-2:]
    if len(digits) == 11 and digits[0] in "78":
        return f"+7***-**-{tail}"
    if raw.lstrip().startswith("+"):
        return f"+***-**-{tail}"
    return f"***-**-{tail}"


def _partial_value(span: DetectedSpan, raw: str) -> str:
    if span.is_secret:
        return _placeholder(span)
    if span.entity_type == CREDIT_CARD:
        return _partial_credit_card(raw)
    if span.entity_type == EMAIL:
        return _partial_email(raw)
    if span.entity_type == PHONE:
        return _partial_phone(raw)
    if span.entity_type == SNILS:
        return f"***-***-*** {_digits(raw)[-2:]}"
    if span.entity_type == INN:
        digits = _digits(raw)
        return "*" * max(0, len(digits) - 2) + digits[-2:]
    if span.entity_type == RU_PASSPORT:
        return f"** ** ****{_digits(raw)[-2:]}"
    if span.entity_type == IPV4:
        return f"***.***.***.{raw.rsplit('.', 1)[-1]}"
    if span.entity_type == IPV6:
        return "****:****:****:****"
    return _placeholder(span)


def _replacement(span: DetectedSpan, raw: str, mode: str) -> str:
    # Secrets are never partially revealed, including in partial mode.
    if span.is_secret or mode in {PLACEHOLDER_MODE, BLOCK_ON_SECRET_MODE}:
        return _placeholder(span)
    return _partial_value(span, raw)


def count_entities(spans: list[DetectedSpan]) -> dict[str, int]:
    """Aggregate resolved spans into JSON-safe entity counters."""

    counts: dict[str, int] = {}
    for span in spans:
        key = _COUNT_KEYS.get(span.entity_type, span.entity_type.lower())
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def mask_text(
    text: str,
    spans: list[DetectedSpan],
    mode: str = PLACEHOLDER_MODE,
) -> MaskOutcome:
    """Mask ``spans`` in ``text`` in a single O(N) pass.

    ``block_on_secret`` masks every detected value and additionally reports
    ``blocked=True`` when at least one secret was found.
    """

    resolved = resolve_overlaps(spans)
    if not resolved:
        return MaskOutcome(text=text, mode=mode)

    effective_mode = mode if mode in MASK_MODES else PLACEHOLDER_MODE
    pieces: list[str] = []
    cursor = 0
    for span in resolved:
        if span.start < cursor:
            continue
        pieces.append(text[cursor : span.start])
        raw = text[span.start : span.end]
        pieces.append(_replacement(span, raw, effective_mode))
        cursor = span.end
    pieces.append(text[cursor:])

    blocked = effective_mode == BLOCK_ON_SECRET_MODE and any(
        span.is_secret for span in resolved
    )
    return MaskOutcome(
        text="".join(pieces),
        spans=tuple(resolved),
        counts=count_entities(resolved),
        mode=effective_mode,
        blocked=blocked,
    )


def has_secret(spans: list[DetectedSpan]) -> bool:
    """Return whether any span belongs to a credential/secret detector."""

    return any(
        span.is_secret or span.entity_type in SECRET_ENTITY_TYPES for span in spans
    )


__all__ = [
    "BLOCK_ON_SECRET_MODE",
    "MASK_MODES",
    "PARTIAL_MODE",
    "PLACEHOLDER_MODE",
    "MaskOutcome",
    "count_entities",
    "has_secret",
    "mask_text",
    "resolve_overlaps",
]
