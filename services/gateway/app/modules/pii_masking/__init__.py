"""Deterministic PII and secret masking module.

Public surface:

* :func:`detect_spans` / :class:`DetectedSpan` - entity detection.
* :func:`resolve_overlaps` / :func:`mask_text` - span merging and replacement.
* :class:`PIIMaskerService` - ``PIIMaskerProtocol`` implementation.
* Mathematical validators used by the detectors.
"""

from .detectors import (
    ALL_ENTITY_TYPES,
    SECRET_ENTITY_TYPES,
    DetectedSpan,
    detect_spans,
    normalize_entities,
)
from .masker import (
    BLOCK_ON_SECRET_MODE,
    MASK_MODES,
    PARTIAL_MODE,
    PLACEHOLDER_MODE,
    MaskOutcome,
    count_entities,
    has_secret,
    mask_text,
    resolve_overlaps,
)
from .service import PIIMaskerService, SecurityDecision
from .validators import (
    is_valid_inn,
    is_valid_luhn,
    is_valid_snils,
    shannon_entropy,
)

__all__ = [
    "ALL_ENTITY_TYPES",
    "BLOCK_ON_SECRET_MODE",
    "MASK_MODES",
    "PARTIAL_MODE",
    "PLACEHOLDER_MODE",
    "SECRET_ENTITY_TYPES",
    "DetectedSpan",
    "MaskOutcome",
    "PIIMaskerService",
    "SecurityDecision",
    "count_entities",
    "detect_spans",
    "has_secret",
    "is_valid_inn",
    "is_valid_luhn",
    "is_valid_snils",
    "mask_text",
    "normalize_entities",
    "resolve_overlaps",
    "shannon_entropy",
]
