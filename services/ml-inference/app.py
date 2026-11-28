import asyncio
import math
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

from providers.deberta_detector import (
    DebertaPromptInjectionDetector,
    DetectorUnavailable,
    InputTooLong,
)
from providers.onnx_embeddings import create_embedding_provider


class EmbeddingProvider(Protocol):
    async def embed(self, text: str) -> list[float]: ...


class DetectionProvider(Protocol):
    mock: bool
    mode: str
    model_name: str
    detail: str

    def detect(self, text: str) -> Any: ...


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
    score: float | None = None
    threshold: float | None = None
    model: str | None = None


app = FastAPI(title="ML inference (mock endpoints and ONNX infrastructure check)")
MODE = os.getenv("ML_INFERENCE_MODE", "mock")
MODEL_PATH = os.getenv("ONNX_MODEL_PATH", "")
EMBEDDING_MODEL_PATH = os.getenv("EMBEDDING_MODEL_PATH", "")
TOKENIZER_PATH = os.getenv("EMBEDDING_TOKENIZER_PATH", "")
EMBEDDING_PROVIDER_ERROR = ""
try:
    embedding_provider = create_embedding_provider(
        mode=os.getenv("EMBEDDING_MODE", "mock"),
        model_path=EMBEDDING_MODEL_PATH,
        tokenizer_path=TOKENIZER_PATH,
        model_name=os.getenv("EMBEDDING_MODEL_NAME"),
    )
except Exception as exc:  # noqa: BLE001 - real mode fails readiness, not import
    EMBEDDING_PROVIDER_ERROR = type(exc).__name__
    embedding_provider = None
PROMPT_INJECTION_MODE = os.getenv("PROMPT_INJECTION_MODE", "mock").strip().lower()
try:
    PROMPT_INJECTION_TIMEOUT_SECONDS = float(
        os.getenv("PROMPT_INJECTION_TIMEOUT_SECONDS", "10")
    )
    PROMPT_INJECTION_MAX_CONCURRENCY = int(
        os.getenv("PROMPT_INJECTION_MAX_CONCURRENCY", "2")
    )
    if (
        not math.isfinite(PROMPT_INJECTION_TIMEOUT_SECONDS)
        or PROMPT_INJECTION_TIMEOUT_SECONDS <= 0
        or PROMPT_INJECTION_MAX_CONCURRENCY < 1
    ):
        raise ValueError
    PROMPT_INJECTION_THRESHOLD = float(os.getenv("PROMPT_INJECTION_THRESHOLD", "0.5"))
    if not 0 <= PROMPT_INJECTION_THRESHOLD <= 1:
        raise ValueError
    DETECTOR_CONFIG_ERROR = ""
except ValueError:
    PROMPT_INJECTION_THRESHOLD = 0.5
    PROMPT_INJECTION_TIMEOUT_SECONDS = 10
    PROMPT_INJECTION_MAX_CONCURRENCY = 2
    DETECTOR_CONFIG_ERROR = "detector_config_invalid"
if PROMPT_INJECTION_MODE not in {"mock", "real"}:
    DETECTOR_CONFIG_ERROR = "mode_invalid"
if PROMPT_INJECTION_MODE == "real":
    detection_provider: DetectionProvider = DebertaPromptInjectionDetector(
        model_path=os.getenv("PROMPT_INJECTION_MODEL_PATH", ""),
        tokenizer_path=os.getenv("PROMPT_INJECTION_TOKENIZER_PATH", ""),
        config_path=os.getenv("PROMPT_INJECTION_CONFIG_PATH", ""),
        threshold=PROMPT_INJECTION_THRESHOLD,
        max_concurrency=PROMPT_INJECTION_MAX_CONCURRENCY,
    )
else:
    detection_provider = HeuristicDetectionProvider()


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
    status = {
        "name": name,
        "ok": True,
        "mode": mode,
        "mock": mock,
        "model": getattr(provider, "model_name", None),
    }
    if hasattr(provider, "ready"):
        status["ok"] = bool(provider.ready)
        if not provider.ready:
            status["detail"] = "detector unavailable"
    return status


def protection_status() -> dict[str, Any]:
    """Describe active protection components; mock is never reported enforced."""

    components = {
        "embeddings": (
            {
                "name": "embeddings",
                "ok": False,
                "mode": "enforced",
                "mock": False,
                "detail": "embedding provider unavailable",
            }
            if embedding_provider is None
            else _component_status("embeddings", embedding_provider)
        ),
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


def detector_unavailable_response(category: str):
    return JSONResponse(
        status_code=503,
        content={
            "status": "unavailable",
            "mock": False,
            "detected": None,
            "detail": "prompt-injection detector unavailable",
            "category": category,
        },
    )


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
    if DETECTOR_CONFIG_ERROR:
        return detector_unavailable_response(DETECTOR_CONFIG_ERROR)
    if PROMPT_INJECTION_MODE == "real" and not getattr(
        detection_provider, "ready", False
    ):
        return detector_unavailable_response(
            getattr(detection_provider, "error", "model_load_failed")
        )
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
    if embedding_provider is None:
        return JSONResponse(
            status_code=503,
            content={
                "status": "unavailable",
                "mock": False,
                "detail": "embedding provider unavailable",
                "category": "embedding_provider_init_failed",
            },
        )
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
    if DETECTOR_CONFIG_ERROR:
        return detector_unavailable_response(DETECTOR_CONFIG_ERROR)
    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(detection_provider.detect, request.text),
            timeout=PROMPT_INJECTION_TIMEOUT_SECONDS,
        )
    except InputTooLong:
        return JSONResponse(
            status_code=422,
            content={
                "status": "unknown",
                "mock": False,
                "detected": None,
                "detail": "input exceeds tokenizer maximum length",
                "category": "input_too_long",
            },
        )
    except DetectorUnavailable as exc:
        if str(exc) == "invalid_model_output" and hasattr(
            detection_provider, "mark_runtime_failed"
        ):
            detection_provider.mark_runtime_failed()
        return detector_unavailable_response(str(exc))
    except TimeoutError:
        if hasattr(detection_provider, "mark_runtime_failed"):
            detection_provider.mark_runtime_failed()
        return detector_unavailable_response("inference_timeout")
    except Exception:  # noqa: BLE001 - never leak errors or return a mock verdict
        if hasattr(detection_provider, "mark_runtime_failed"):
            detection_provider.mark_runtime_failed()
        return detector_unavailable_response("inference_failed")
    if isinstance(result, tuple):
        detected, score = result
        return PromptInjectionResponse(
            detected=detected,
            score=score,
            threshold=getattr(detection_provider, "threshold", None),
            model=detection_provider.model_name,
            mock=detection_provider.mock,
            detail=detection_provider.detail,
        )
    return PromptInjectionResponse(
        detected=result, mock=detection_provider.mock, detail=detection_provider.detail
    )
