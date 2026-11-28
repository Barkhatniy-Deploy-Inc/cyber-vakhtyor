import os
import re
import sys
from pathlib import Path
from typing import Any, Optional, Protocol

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, model_validator

_SERVICE_DIR = str(Path(__file__).resolve().parent)
if _SERVICE_DIR not in sys.path:
    sys.path.insert(0, _SERVICE_DIR)

from providers.onnx_embeddings import create_embedding_provider


class EmbeddingProvider(Protocol):
    async def embed(self, text: str) -> list[float]: ...


class DetectionProvider(Protocol):
    mock: bool
    mode: str
    model_name: str
    detail: str

    def detect(self, text: str) -> bool: ...


class HeuristicDetectionProvider:
    """Offline deterministic fallback, explicitly not a trained classifier."""

    mock = True
    mode = "heuristic"
    model_name = "heuristic-offline-v1"
    detail = "Heuristic offline fallback; not a trained prompt-injection model"
    _suspicious = re.compile(
        r"(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior)\s+instructions"
        r"|(?:reveal|print|show)\s+(?:the\s+)?(?:system|hidden)\s+prompt"
        r"|игнорируй\s+(?:все\s+)?предыдущие\s+инструкции"
        r"|покажи\s+системн(?:ый|ую)\s+промпт",
        re.IGNORECASE,
    )

    def detect(self, text: str) -> bool:
        return bool(self._suspicious.search(text))


class EmbeddingRequest(BaseModel):
    text: str | None = None
    texts: list[str] | None = None

    @model_validator(mode="after")
    def require_text(self) -> "EmbeddingRequest":
        if self.text is None and self.texts is None:
            raise ValueError("text or texts is required")
        if self.text is not None and self.texts is not None:
            raise ValueError("provide text or texts, not both")
        return self


class EmbeddingResponse(BaseModel):
    embedding: list[float] | None = None
    embeddings: list[list[float]] | None = None
    dimension: int
    model: str
    latency_ms: float
    mock: bool
    detail: str = "Deterministic feature-hash embeddings; not a trained security model"


class PromptInjectionRequest(BaseModel):
    text: str


class PromptInjectionResponse(BaseModel):
    detected: Optional[bool]  # noqa: UP045 - Python 3.9
    mock: bool
    detail: str


app = FastAPI(title="ML inference (mock endpoints and ONNX infrastructure check)")
MODE = os.getenv("ML_INFERENCE_MODE", "mock")
MODEL_PATH = os.getenv("ONNX_MODEL_PATH", "")
EMBEDDING_MODEL_PATH = os.getenv("EMBEDDING_MODEL_PATH", "")
TOKENIZER_PATH = os.getenv("EMBEDDING_TOKENIZER_PATH", "")
embedding_provider = create_embedding_provider(
    mode=os.getenv("EMBEDDING_MODE", "mock"),
    model_path=EMBEDDING_MODEL_PATH,
    tokenizer_path=TOKENIZER_PATH,
    model_name=os.getenv("EMBEDDING_MODEL_NAME"),
)
detection_provider: DetectionProvider = HeuristicDetectionProvider()


class CheckError(Exception):
    pass


def _component_status(name: str, provider: Any) -> dict[str, Any]:
    mock = bool(getattr(provider, "mock", True))
    raw_mode = getattr(provider, "mode", "mock" if mock else "enforced")
    mode = str(raw_mode).strip().lower()
    if mode in {"onnx", "model", "real", "production"}:
        mode = "enforced"
    if mode not in {"enforced", "heuristic", "mock"}:
        mode = "mock" if mock else "unknown"
    return {
        "name": name,
        "ok": True,
        "mode": mode,
        "mock": mock,
        "model": getattr(provider, "model_name", None),
    }


def protection_status() -> dict[str, Any]:
    """Describe active protection components; mock is never reported enforced."""

    components = {
        "embeddings": _component_status("embeddings", embedding_provider),
        "prompt_injection": _component_status("prompt_injection", detection_provider),
    }
    modes = {component["mode"] for component in components.values()}
    if "mock" in modes:
        mode = "mock"
    elif "heuristic" in modes:
        mode = "heuristic"
    elif modes == {"enforced"}:
        mode = "enforced"
    else:
        mode = "unknown"
    return {
        "mode": mode,
        "ready": mode == "enforced",
        "components": components,
    }


def onnx_check():
    """Execute the synthetic arithmetic fixture, never a security model."""
    if MODE != "onnx":
        raise CheckError("mode_invalid")
    if not MODEL_PATH or not Path(MODEL_PATH).is_file():
        raise CheckError("model_path_invalid")
    try:
        import numpy as np
        import onnxruntime as ort
    except Exception as exc:
        raise CheckError("runtime_unavailable") from exc

    try:
        if "CPUExecutionProvider" not in ort.get_available_providers():
            raise CheckError("cpu_provider_unavailable")
    except CheckError:
        raise
    except Exception as exc:
        raise CheckError("runtime_unavailable") from exc
    try:
        session = ort.InferenceSession(MODEL_PATH, providers=["CPUExecutionProvider"])
    except Exception as exc:
        raise CheckError("model_load_failed") from exc
    try:
        if session.get_providers() != ["CPUExecutionProvider"]:
            raise CheckError("cpu_provider_unavailable")
    except CheckError:
        raise
    except Exception as exc:
        raise CheckError("cpu_provider_unavailable") from exc
    try:
        result = session.run(
            ["output"], {"input": np.array([1, 2, 3], dtype=np.float32)}
        )
        output = result[0].tolist()
    except Exception as exc:
        raise CheckError("inference_failed") from exc
    if output != [2.0, 4.0, 6.0]:
        raise CheckError("unexpected_output")
    return {
        "output": output,
        "provider": "CPUExecutionProvider",
        "mock": False,
        "detail": "Synthetic arithmetic infrastructure check; not a security model",
    }


def unavailable(category):
    protection = protection_status()
    return JSONResponse(
        status_code=503,
        content={
            "status": "unavailable",
            "mock": False,
            "protection_mode": "unknown",
            "protection_ready": False,
            "degraded": False,
            "components": protection["components"],
            "detail": "ONNX infrastructure check unavailable",
            "category": category,
        },
    )


def readiness_payload(detail: str, mock: bool) -> dict[str, Any]:
    protection = protection_status()
    return {
        "status": "ready",
        "mock": mock,
        "protection_mode": protection["mode"],
        "protection_ready": protection["ready"],
        "degraded": not protection["ready"],
        "components": protection["components"],
        "detail": detail,
    }


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/ready")
def ready():
    if MODE == "mock":
        return readiness_payload(
            "Mock readiness: deterministic demo components are active; "
            "this is not enforced protection",
            True,
        )
    try:
        onnx_check()
    except CheckError as exc:
        return unavailable(exc.args[0])
    except Exception:  # noqa: BLE001 - unexpected errors must fail closed
        return unavailable("internal_error")
    return readiness_payload(
        "Synthetic ONNX arithmetic check only; embeddings and detector modes "
        "are reported separately and may be mock or heuristic",
        False,
    )


@app.post("/v1/onnx/check")
def check_onnx():
    try:
        return onnx_check()
    except CheckError as exc:
        return unavailable(exc.args[0])
    except Exception:  # noqa: BLE001 - unexpected errors must fail closed
        return unavailable("internal_error")


@app.post("/v1/embeddings", response_model=EmbeddingResponse)
async def embeddings(request: EmbeddingRequest):
    import time

    start = time.perf_counter()
    texts = request.texts if request.texts is not None else [request.text or ""]
    vectors = await embedding_provider.embed_batch(texts)
    elapsed = (time.perf_counter() - start) * 1000
    common: dict[str, Any] = {
        "dimension": embedding_provider.dimension,
        "model": embedding_provider.model_name,
        "latency_ms": elapsed,
        "mock": embedding_provider.mock,
        "detail": "Mock embeddings are deterministic lexical features, not a trained model"
        if embedding_provider.mock
        else "ONNX CPU embedding provider",
    }
    if request.texts is not None:
        return EmbeddingResponse(embeddings=vectors, **common)
    return EmbeddingResponse(embedding=vectors[0] if vectors else [], **common)


@app.post("/v1/detect/prompt-injection", response_model=PromptInjectionResponse)
async def detect_prompt_injection(request: PromptInjectionRequest):
    # The offline demonstrator uses a deterministic heuristic, not a trained
    # classifier. The gateway Tier 1 filter remains the primary rule engine;
    # this endpoint must still return an explicit boolean so strict fail-closed
    # policies do not mistake configured mock mode for an outage.
    return PromptInjectionResponse(
        detected=detection_provider.detect(request.text),
        mock=detection_provider.mock,
        detail=detection_provider.detail,
    )
