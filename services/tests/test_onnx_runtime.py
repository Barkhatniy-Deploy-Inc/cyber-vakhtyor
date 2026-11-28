import importlib.util
from pathlib import Path

import httpx
import pytest

SERVICE = Path(__file__).parents[1] / "ml-inference"


def load_app(monkeypatch, mode, path=None):
    monkeypatch.setenv("ML_INFERENCE_MODE", mode)
    if path is None:
        monkeypatch.delenv("ONNX_MODEL_PATH", raising=False)
    else:
        monkeypatch.setenv("ONNX_MODEL_PATH", str(path))
    spec = importlib.util.spec_from_file_location(
        "onnx_ml_inference", SERVICE / "app.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.app


@pytest.mark.asyncio
async def test_synthetic_model_runs_on_cpu(monkeypatch):
    app = load_app(monkeypatch, "onnx", SERVICE / "synthetic.onnx")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        ready = await client.get("/ready")
        assert ready.status_code == 200
        assert ready.json()["mock"] is False
        result = await client.post("/v1/onnx/check")
        assert result.status_code == 200
        assert result.json()["output"] == [2.0, 4.0, 6.0]
        assert result.json()["provider"] == "CPUExecutionProvider"
        assert (await client.post("/v1/embeddings", json={"text": "hello"})).json()[
            "mock"
        ] is True


@pytest.mark.asyncio
async def test_synthetic_onnx_check_is_not_reported_as_protection(monkeypatch):
    app = load_app(monkeypatch, "onnx", SERVICE / "synthetic.onnx")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        ready = await client.get("/ready")

    body = ready.json()
    assert ready.status_code == 200
    assert body["mock"] is False
    assert body["protection_mode"] == "mock"
    assert body["protection_ready"] is False
    assert body["components"]["embeddings"]["mode"] == "mock"
    assert body["components"]["prompt_injection"]["mode"] == "heuristic"


@pytest.mark.asyncio
@pytest.mark.parametrize("content", [None, b"corrupted"])
async def test_missing_or_corrupt_model_is_unready_not_mock(
    monkeypatch, tmp_path, content
):
    path = tmp_path / "model.onnx"
    if content is not None:
        path.write_bytes(content)
    app = load_app(monkeypatch, "onnx", path)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        assert (await client.get("/health")).status_code == 200
        ready = await client.get("/ready")
        assert ready.status_code == 503
        assert ready.json()["mock"] is False
        assert ready.json()["category"] == (
            "model_load_failed" if content else "model_path_invalid"
        )
        assert (await client.post("/v1/onnx/check")).status_code == 503


@pytest.mark.asyncio
async def test_explicit_mock_and_invalid_mode(monkeypatch):
    for mode, status in [("mock", 200), ("invalid", 503), ("onnx", 503)]:
        app = load_app(monkeypatch, mode)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            response = await client.get("/ready")
            assert response.status_code == status
            assert response.json()["mock"] is (mode == "mock")
            assert (await client.post("/v1/onnx/check")).status_code == 503


@pytest.mark.asyncio
async def test_unavailable_runtime_does_not_fall_back(monkeypatch):
    import sys

    app = load_app(monkeypatch, "onnx", SERVICE / "synthetic.onnx")
    monkeypatch.setitem(sys.modules, "onnxruntime", None)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/ready")
        assert response.status_code == 503
        assert response.json()["mock"] is False
        assert response.json()["category"] == "runtime_unavailable"


@pytest.mark.asyncio
async def test_no_cpu_provider_is_unready(monkeypatch):
    import onnxruntime

    app = load_app(monkeypatch, "onnx", SERVICE / "synthetic.onnx")
    monkeypatch.setattr(onnxruntime, "get_available_providers", list)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/ready")
        assert response.status_code == 503
        assert response.json()["category"] == "cpu_provider_unavailable"


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["providers", "run"])
async def test_session_failure_is_categorized_without_secrets(monkeypatch, failure):
    import onnxruntime

    secret = "secret-token-and-path-/private/model.onnx"

    class Session:
        def get_providers(self):
            return (
                ["OtherProvider"]
                if failure == "providers"
                else ["CPUExecutionProvider"]
            )

        def run(self, *_args):
            raise RuntimeError(secret)

    monkeypatch.setattr(
        onnxruntime, "InferenceSession", lambda *_args, **_kwargs: Session()
    )
    app = load_app(monkeypatch, "onnx", SERVICE / "synthetic.onnx")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        for response in (
            await client.get("/ready"),
            await client.post("/v1/onnx/check"),
        ):
            assert response.status_code == 503
            assert response.json()["mock"] is False
            assert response.json()["category"] == (
                "cpu_provider_unavailable"
                if failure == "providers"
                else "inference_failed"
            )
            assert secret not in response.text
            assert str(SERVICE) not in response.text
