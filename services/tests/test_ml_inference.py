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
                assert response.json()["embedding"] == []
            else:
                assert response.json()["detected"] is None
            assert (await client.post(path, json={})).status_code == 422
