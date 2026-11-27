import os
from pathlib import Path
from typing import Optional, Protocol

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel


class EmbeddingProvider(Protocol):
    async def embed(self, text: str) -> list[float]: ...


class EmbeddingRequest(BaseModel):
    text: str


class EmbeddingResponse(BaseModel):
    embedding: list[float]
    mock: bool
    detail: str


class PromptInjectionRequest(BaseModel):
    text: str


class PromptInjectionResponse(BaseModel):
    detected: Optional[bool]  # noqa: UP045 - Python 3.9
    mock: bool
    detail: str


app = FastAPI(title="ML inference (mock endpoints and ONNX infrastructure check)")
MODE = os.getenv("ML_INFERENCE_MODE", "mock")
MODEL_PATH = os.getenv("ONNX_MODEL_PATH", "")


class CheckError(Exception):
    pass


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
    return JSONResponse(
        status_code=503,
        content={
            "status": "unavailable",
            "mock": False,
            "detail": "ONNX infrastructure check unavailable",
            "category": category,
        },
    )


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/ready")
def ready():
    if MODE == "mock":
        return {"status": "ready", "mock": True}
    try:
        onnx_check()
    except CheckError as exc:
        return unavailable(exc.args[0])
    except Exception:  # noqa: BLE001 - unexpected errors must fail closed
        return unavailable("internal_error")
    return {
        "status": "ready",
        "mock": False,
        "detail": "Synthetic ONNX infrastructure check only",
    }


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
    return EmbeddingResponse(
        embedding=[], mock=True, detail="Embeddings are not implemented"
    )


@app.post("/v1/detect/prompt-injection", response_model=PromptInjectionResponse)
async def detect_prompt_injection(request: PromptInjectionRequest):
    return PromptInjectionResponse(
        detected=None, mock=True, detail="Prompt injection detection is not implemented"
    )
