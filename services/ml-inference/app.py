from typing import Optional, Protocol

from fastapi import FastAPI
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


app = FastAPI(title="ML inference (mock)")


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/ready")
async def ready():
    return {"status": "ready", "mock": True}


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
