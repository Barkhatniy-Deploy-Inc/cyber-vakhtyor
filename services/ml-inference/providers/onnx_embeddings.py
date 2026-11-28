"""Embedding providers for ``ml-inference``.

The deterministic mock is always available and is used by unit tests, local
Compose runs, and any deployment that has not mounted a model.  The optional
ONNX provider runs a CPU-only sentence-embedding graph and applies L2
normalization so the gateway can use a single dot product for cosine
similarity.

A real model should be paired with its HuggingFace ``tokenizer.json``.  If the
optional ``tokenizers`` package is not installed, the provider still works with
compatible test graphs by using a deterministic hash tokenizer; a production
deployment must install ``tokenizers`` and provide ``tokenizer.json``.
"""

from __future__ import annotations

import hashlib
import logging
import math
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

import numpy as np

logger = logging.getLogger("ml_inference.embeddings")

MOCK_DIMENSION = 312
MODEL_NAME = "deterministic-hash-embedding-v1"
_TOKEN_RE = re.compile(r"[0-9A-Za-zА-Яа-яЁё_]+", re.UNICODE)


class EmbeddingProvider(Protocol):
    dimension: int
    model_name: str
    mock: bool

    async def embed(self, text: str) -> list[float]: ...

    async def embed_batch(self, texts: Sequence[str]) -> list[list[float]]: ...


def l2_normalize(vector: Any) -> np.ndarray:
    """Normalize a vector, returning zeros for empty/degenerate input."""

    array = np.asarray(vector, dtype=np.float32).reshape(-1)
    if array.size == 0:
        return array
    norm = float(np.linalg.norm(array))
    if not math.isfinite(norm) or norm <= 1e-12:
        return np.zeros_like(array, dtype=np.float32)
    return (array / np.float32(norm)).astype(np.float32, copy=False)


def _features(text: str) -> list[str]:
    """Cheap lexical features shared by deterministic mock embeddings."""

    lowered = (text or "").lower().strip()
    tokens = _TOKEN_RE.findall(lowered)
    features = list(tokens)
    for token in tokens:
        if len(token) >= 4:
            features.extend(
                f"#{token[index : index + 3]}" for index in range(len(token) - 2)
            )
    return features or [lowered or ""]


class DeterministicMockEmbeddingProvider:
    """Stable feature-hashing embeddings with no model download.

    Similar wording produces correlated vectors, which makes local demos of
    anchor probing useful while remaining fully deterministic across runs.
    """

    mock = True

    def __init__(self, dimension: int = MOCK_DIMENSION) -> None:
        self.dimension = max(1, int(dimension or MOCK_DIMENSION))
        self.model_name = MODEL_NAME

    async def embed(self, text: str) -> list[float]:
        return self._vector(text).tolist()

    async def embed_batch(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._vector(text).tolist() for text in texts]

    embed_many = embed_batch

    def _vector(self, text: str) -> np.ndarray:
        vector = np.zeros(self.dimension, dtype=np.float32)
        for feature in _features(text):
            digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
            value = int.from_bytes(digest, "big")
            index = value % self.dimension
            sign = 1.0 if (value >> 63) & 1 else -1.0
            vector[index] += np.float32(sign)
        if not np.any(vector):
            vector[0] = np.float32(1.0)
        return l2_normalize(vector)


# Clearer name for callers that do not care about the implementation detail.
MockEmbeddingProvider = DeterministicMockEmbeddingProvider


class OnnxEmbeddingProvider:
    """CPU ONNX sentence-embedding provider with mean/CLS pooling."""

    mock = False

    def __init__(
        self,
        model_path: str | Path,
        tokenizer_path: str | Path | None = None,
        *,
        dimension: int = 0,
        model_name: str | None = None,
        max_length: int = 128,
        pooling: str = "mean",
        session: Any | None = None,
        tokenizer: Any | None = None,
    ) -> None:
        self.model_name = model_name or Path(model_path).stem
        self.max_length = max(1, int(max_length))
        self.pooling = pooling if pooling in {"mean", "cls"} else "mean"
        self.dimension = max(0, int(dimension or 0))
        if session is None:
            try:
                import onnxruntime as ort
            except Exception as exc:  # pragma: no cover - depends on runtime
                raise RuntimeError("onnxruntime is unavailable") from exc
            path = Path(model_path)
            if not path.is_file():
                raise FileNotFoundError(f"model not found: {path}")
            session = ort.InferenceSession(
                str(path), providers=["CPUExecutionProvider"]
            )
        self._session = session
        self._input_names = {
            item.name for item in getattr(session, "get_inputs", list)()
        }
        self._output_names = [
            item.name for item in getattr(session, "get_outputs", list)()
        ]
        self._tokenizer = (
            tokenizer if tokenizer is not None else self._load_tokenizer(tokenizer_path)
        )

    @staticmethod
    def _load_tokenizer(tokenizer_path: str | Path | None) -> Any | None:
        if not tokenizer_path:
            return None
        path = Path(tokenizer_path)
        if not path.is_file():
            return None
        try:
            from tokenizers import Tokenizer
        except Exception:  # noqa: BLE001 - tokenizer is an optional dependency
            return None
        try:
            tokenizer = Tokenizer.from_file(str(path))
            tokenizer.enable_truncation(max_length=128)
            return tokenizer
        except Exception:  # noqa: BLE001 - malformed optional tokenizer
            return None

    async def embed(self, text: str) -> list[float]:
        vectors = await self.embed_batch([text])
        return vectors[0]

    async def embed_batch(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        input_ids, attention_mask = self._encode_batch(list(texts))
        feeds: dict[str, np.ndarray] = {}
        for name in self._input_names:
            if name in {"input_ids", "input_ids:0"}:
                feeds[name] = input_ids
            elif name in {"attention_mask", "attention_mask:0"}:
                feeds[name] = attention_mask
            elif name in {"token_type_ids", "segment_ids", "token_type_ids:0"}:
                feeds[name] = np.zeros_like(input_ids)
        outputs = self._session.run(None, feeds)
        embedding = self._select_output(outputs)
        if embedding.ndim == 3:
            embedding = self._pool(embedding, attention_mask)
        if embedding.ndim != 2 or embedding.shape[0] != len(texts):
            raise ValueError("embedding model returned an unexpected shape")
        self.dimension = int(embedding.shape[1])
        return [l2_normalize(row).tolist() for row in embedding]

    embed_many = embed_batch

    def _encode_batch(self, texts: list[str]) -> tuple[np.ndarray, np.ndarray]:
        if self._tokenizer is not None:
            encodings = self._tokenizer.encode_batch(texts)
            rows = [list(encoding.ids) for encoding in encodings]
            masks = [list(encoding.attention_mask) for encoding in encodings]
        else:
            rows, masks = [], []
            for text in texts:
                ids = self._hash_ids(text)
                rows.append(ids)
                masks.append([1] * len(ids))
        width = max(len(row) for row in rows)
        padded_ids = [row + [0] * (width - len(row)) for row in rows]
        padded_masks = [mask + [0] * (width - len(mask)) for mask in masks]
        return (
            np.asarray(padded_ids, dtype=np.int64),
            np.asarray(padded_masks, dtype=np.int64),
        )

    def _hash_ids(self, text: str) -> list[int]:
        token_ids = []
        for token in _TOKEN_RE.findall((text or "").lower()):
            digest = hashlib.blake2b(token.encode("utf-8"), digest_size=4).digest()
            token_ids.append(1 + int.from_bytes(digest, "big") % 30_000)
        token_ids = token_ids[: self.max_length - 2]
        return [101, *token_ids, 102]

    def _select_output(self, outputs: Sequence[Any]) -> np.ndarray:
        selected: Any | None = None
        for name, output in zip(self._output_names, outputs):
            if name in {"sentence_embedding", "embeddings", "pooler_output"}:
                selected = output
                break
        if selected is None:
            for output in outputs:
                array = np.asarray(output)
                if array.ndim in {2, 3}:
                    selected = output
                    break
        if selected is None:
            selected = outputs[0]
        return np.asarray(selected, dtype=np.float32)

    def _pool(self, hidden: np.ndarray, attention_mask: np.ndarray) -> np.ndarray:
        if self.pooling == "cls":
            return hidden[:, 0, :]
        if hidden.shape[1] != attention_mask.shape[1]:
            return hidden.mean(axis=1)
        mask = attention_mask.astype(np.float32)[:, :, None]
        summed = np.sum(hidden * mask, axis=1)
        counts = np.maximum(mask.sum(axis=1), 1.0)
        return summed / counts


def create_embedding_provider(
    *,
    mode: str = "mock",
    model_path: str = "",
    tokenizer_path: str = "",
    dimension: int = MOCK_DIMENSION,
    model_name: str | None = None,
    max_length: int = 128,
    pooling: str = "mean",
) -> EmbeddingProvider:
    """Create the ONNX provider when configured, else the deterministic mock."""

    if str(mode).lower() == "onnx" and model_path:
        path = Path(model_path)
        if path.is_file():
            try:
                return OnnxEmbeddingProvider(
                    path,
                    tokenizer_path or None,
                    dimension=dimension,
                    model_name=model_name,
                    max_length=max_length,
                    pooling=pooling,
                )
            except Exception:  # noqa: BLE001 - optional model degrades to mock
                logger.warning(
                    '{"event":"embedding_model_unavailable","fallback":"mock"}'
                )
        else:
            logger.warning('{"event":"embedding_model_missing","fallback":"mock"}')
    return DeterministicMockEmbeddingProvider(dimension=dimension)


__all__ = [
    "MOCK_DIMENSION",
    "MODEL_NAME",
    "DeterministicMockEmbeddingProvider",
    "EmbeddingProvider",
    "MockEmbeddingProvider",
    "OnnxEmbeddingProvider",
    "create_embedding_provider",
    "l2_normalize",
]
