import importlib.util
from pathlib import Path

import httpx
import pytest


@pytest.fixture
def ml():
    path = Path(__file__).parents[1] / "ml-inference" / "app.py"
    spec = importlib.util.spec_from_file_location("ml_inference", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.asyncio
async def test_ml_mock_endpoints(ml):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ml.app), base_url="http://test"
    ) as client:
        assert (await client.get("/health")).status_code == 200
        assert (await client.get("/ready")).json()["mock"] is True
        for path in ("/v1/embeddings", "/v1/detect/prompt-injection"):
            response = await client.post(path, json={"text": "hello"})
            assert response.status_code == 200
            assert response.json()["mock"] is True
            if path.endswith("embeddings"):
                embedding = response.json()["embedding"]
                assert len(embedding) == 312
                assert sum(value * value for value in embedding) == pytest.approx(1.0)
            else:
                assert response.json()["detected"] is False
                assert response.json()["mock"] is True
                assert "heuristic" in response.json()["detail"].lower()
            assert (await client.post(path, json={})).status_code == 422


@pytest.mark.asyncio
async def test_ml_ready_reports_mock_protection(ml):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ml.app), base_url="http://test"
    ) as client:
        body = (await client.get("/ready")).json()

    assert body["status"] == "ready"
    assert body["mock"] is True
    assert body["protection_mode"] == "mock"
    assert body["protection_ready"] is False
    assert body["degraded"] is True
    assert body["components"]["embeddings"]["mode"] == "mock"
    assert body["components"]["prompt_injection"]["mode"] == "heuristic"


@pytest.mark.asyncio
async def test_ml_ready_reports_enforced_protection_with_real_providers(
    ml, monkeypatch
):
    class RealEmbeddings:
        mock = False
        mode = "enforced"
        model_name = "test-embedding"
        dimension = 4

        async def embed(self, text):
            return [1.0, 0.0, 0.0, 0.0]

        async def embed_batch(self, texts):
            return [await self.embed(text) for text in texts]

    class RealDetector:
        mock = False
        mode = "enforced"
        model_name = "test-detector"
        detail = "trained detector"

        def detect(self, text):
            return False

    monkeypatch.setattr(ml, "embedding_provider", RealEmbeddings())
    monkeypatch.setattr(ml, "detection_provider", RealDetector())
    monkeypatch.setattr(ml, "MODE", "onnx")
    monkeypatch.setattr(ml, "onnx_check", lambda: {"output": [2.0, 4.0, 6.0]})

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ml.app), base_url="http://test"
    ) as client:
        body = (await client.get("/ready")).json()

    assert body["status"] == "ready"
    assert body["mock"] is False
    assert body["protection_mode"] == "enforced"
    assert body["protection_ready"] is True
    assert body["components"]["embeddings"]["mode"] == "enforced"
    assert body["components"]["prompt_injection"]["mode"] == "enforced"


@pytest.mark.asyncio
async def test_ml_batch_embeddings_are_normalized_and_deterministic(ml):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ml.app), base_url="http://test"
    ) as client:
        first = await client.post("/v1/embeddings", json={"texts": ["alpha", "beta"]})
        second = await client.post("/v1/embeddings", json={"texts": ["alpha", "beta"]})
    assert first.status_code == 200
    payload = first.json()
    assert payload["mock"] is True
    assert len(payload["embeddings"]) == 2
    assert payload["embeddings"] == second.json()["embeddings"]
    assert all(
        sum(value * value for value in vector) == pytest.approx(1.0)
        for vector in payload["embeddings"]
    )
