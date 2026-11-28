"""Semantic rate limiting (anchor probing, paraphrase window, classic RPM)."""

from .anchors import ANCHOR_PHRASES, ANCHORS, AnchorMatrix, build_anchor_matrix
from .service import SemanticRateLimiterService
from .store import (
    RateLimitState,
    SemanticRateLimitStore,
    decode_history_record,
    encode_history_record,
)

__all__ = [
    "ANCHORS",
    "ANCHOR_PHRASES",
    "AnchorMatrix",
    "RateLimitState",
    "SemanticRateLimitService",
    "SemanticRateLimitStore",
    "SemanticRateLimiterService",
    "build_anchor_matrix",
    "decode_history_record",
    "encode_history_record",
]

# Backwards-friendly alias for callers that use the shorter service name.
SemanticRateLimitService = SemanticRateLimiterService
