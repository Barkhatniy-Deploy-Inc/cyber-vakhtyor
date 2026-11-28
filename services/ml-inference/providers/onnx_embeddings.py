"""Embedding providers for ``ml-inference``.

The mock is deterministic. The real provider requires a multilingual-e5-small
ONNX graph and its HuggingFace tokenizer and runs exclusively on CPU.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

import numpy as np

MOCK_DIMENSION = 312
E5_DIMENSION = 384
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
    """CPU multilingual-e5-small provider using query embeddings."""

    mock = False

    def __init__(
        self,
        model_path: str | Path,
        tokenizer_path: str | Path | None = None,
        *,
        dimension: int = 0,
        model_name: str | None = None,
        max_length: int = 512,
        pooling: str = "mean",
        session: Any | None = None,
        tokenizer: Any | None = None,
    ) -> None:
        self.model_name = model_name or Path(model_path).stem
        self.max_length = min(512, max(1, int(max_length)))
        self.pooling = "mean"
        self.dimension = E5_DIMENSION
        if session is None:
            path = Path(model_path)
            if not model_path or not path.is_file():
                raise FileNotFoundError(f"model not found: {model_path}")
            try:
                import onnxruntime as ort
            except Exception as exc:  # pragma: no cover - depends on runtime
                raise RuntimeError("onnxruntime is unavailable") from exc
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
        self._tokenizer.enable_truncation(max_length=self.max_length)
        padding = getattr(self._tokenizer, "padding", None)
        self._pad_id = padding.get("pad_id") if isinstance(padding, dict) else None
        if self._pad_id is None:
            for token in ("<pad>", "[PAD]"):
                self._pad_id = self._tokenizer.token_to_id(token)
                if self._pad_id is not None:
                    break
        if self._pad_id is None:
            raise ValueError("tokenizer does not define a padding token")

    @staticmethod
    def _load_tokenizer(tokenizer_path: str | Path | None) -> Any:
        if not tokenizer_path:
            raise ValueError("tokenizer.json is required for ONNX embeddings")
        path = Path(tokenizer_path)
        if not path.is_file():
            raise FileNotFoundError(f"tokenizer not found: {path}")
        try:
            from tokenizers import Tokenizer
        except ImportError as exc:
            raise RuntimeError("tokenizers is unavailable") from exc
        try:
            return Tokenizer.from_file(str(path))
        except Exception as exc:
            raise ValueError(f"failed to load tokenizer: {path}") from exc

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
        if (
            embedding.ndim != 3
            or embedding.shape[:2] != input_ids.shape
            or embedding.shape[2] != E5_DIMENSION
        ):
            raise ValueError("embedding model returned an unexpected shape")
        embedding = self._pool(embedding, attention_mask)
        if not np.isfinite(embedding).all():
            raise ValueError("embedding model returned non-finite values")
        return [l2_normalize(row).tolist() for row in embedding]

    embed_many = embed_batch

    def _encode_batch(self, texts: list[str]) -> tuple[np.ndarray, np.ndarray]:
        encodings = self._tokenizer.encode_batch([f"query: {text}" for text in texts])
        rows = [list(encoding.ids) for encoding in encodings]
        masks = [list(encoding.attention_mask) for encoding in encodings]
        width = max(len(row) for row in rows)
        padded_ids = [row + [self._pad_id] * (width - len(row)) for row in rows]
        padded_masks = [mask + [0] * (width - len(mask)) for mask in masks]
        return (
            np.asarray(padded_ids, dtype=np.int64),
            np.asarray(padded_masks, dtype=np.int64),
        )

    def _select_output(self, outputs: Sequence[Any]) -> np.ndarray:
        for name, output in zip(self._output_names, outputs):
            if name == "last_hidden_state":
                return np.asarray(output, dtype=np.float32)
        raise ValueError("embedding model has no last_hidden_state output")

    def _pool(self, hidden: np.ndarray, attention_mask: np.ndarray) -> np.ndarray:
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
    max_length: int = 512,
    pooling: str = "mean",
) -> EmbeddingProvider:
    """Create the requested provider; ONNX configuration errors are fatal."""

    if str(mode).lower() in {"onnx", "real"}:
        return OnnxEmbeddingProvider(
            model_path,
            tokenizer_path or None,
            dimension=dimension,
            model_name=model_name,
            max_length=max_length,
            pooling=pooling,
        )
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
