import asyncio
import importlib.util
import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import httpx
import numpy as np
import pytest

SERVICE = Path(__file__).parents[1] / "ml-inference"


def load_app(monkeypatch, model_dir, mode="real"):
    monkeypatch.setenv("PROMPT_INJECTION_MODE", mode)
    monkeypatch.setenv("PROMPT_INJECTION_MODEL_PATH", str(model_dir / "model.onnx"))
    monkeypatch.setenv(
        "PROMPT_INJECTION_TOKENIZER_PATH", str(model_dir / "tokenizer.json")
    )
    monkeypatch.setenv("PROMPT_INJECTION_CONFIG_PATH", str(model_dir / "config.json"))
    spec = importlib.util.spec_from_file_location(
        "deberta_test_app", SERVICE / "app.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.app


@pytest.fixture
def artifacts(tmp_path):
    (tmp_path / "model.onnx").write_bytes(b"stub")
    (tmp_path / "tokenizer.json").write_text("{}")
    (tmp_path / "config.json").write_text(
        json.dumps({"id2label": {"0": "SAFE", "1": "INJECTION"}})
    )
    return tmp_path


@pytest.fixture
def runtime(monkeypatch):
    class Tokenizer:
        @staticmethod
        def from_file(path):
            return Tokenizer()

        def enable_truncation(self, max_length):
            assert max_length == 512

        def no_truncation(self):
            pass

        def encode(self, text):
            if text == "long":
                return SimpleNamespace(
                    ids=list(range(513)), attention_mask=[1] * 513, type_ids=[0] * 513
                )
            return SimpleNamespace(ids=[1, 2], attention_mask=[1, 1], type_ids=[0, 0])

    class Session:
        def __init__(self, path, providers):
            assert providers == ["CPUExecutionProvider"]

        def get_providers(self):
            return ["CPUExecutionProvider"]

        def get_inputs(self):
            return [
                SimpleNamespace(name="input_ids", type="tensor(int64)"),
                SimpleNamespace(name="attention_mask", type="tensor(int64)"),
            ]

        def get_outputs(self):
            return [SimpleNamespace(name="logits")]

        def run(self, names, inputs):
            assert names == ["logits"]
            assert inputs["input_ids"].tolist() == [[1, 2]]
            return [np.array([[0.0, 2.0]], dtype=np.float32)]

    monkeypatch.setitem(sys.modules, "tokenizers", SimpleNamespace(Tokenizer=Tokenizer))
    monkeypatch.setitem(
        sys.modules,
        "onnxruntime",
        SimpleNamespace(
            InferenceSession=Session,
            get_available_providers=lambda: ["CPUExecutionProvider"],
        ),
    )


@pytest.mark.asyncio
async def test_real_detector_returns_injection_probability(
    monkeypatch, artifacts, runtime
):
    monkeypatch.setenv("PROMPT_INJECTION_THRESHOLD", "0.9")
    app = load_app(monkeypatch, artifacts)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        assert (await client.get("/ready")).status_code == 200
        response = await client.post(
            "/v1/detect/prompt-injection", json={"text": "test"}
        )
    assert response.status_code == 200
    assert response.json()["score"] == pytest.approx(0.880797, rel=1e-5)
    assert response.json()["detected"] is False
    assert response.json()["mock"] is False


@pytest.mark.asyncio
async def test_invalid_mode_is_not_a_mock_fallback(monkeypatch, artifacts):
    app = load_app(monkeypatch, artifacts, mode="reel")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        assert (await client.get("/ready")).status_code == 503
        assert (
            await client.post("/v1/detect/prompt-injection", json={"text": "x"})
        ).status_code == 503


@pytest.mark.asyncio
async def test_inference_error_is_explicit(monkeypatch, artifacts, runtime):
    app = load_app(monkeypatch, artifacts)
    import onnxruntime

    monkeypatch.setattr(
        onnxruntime.InferenceSession,
        "run",
        lambda *args: (_ for _ in ()).throw(RuntimeError("secret")),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post("/v1/detect/prompt-injection", json={"text": "x"})
    assert response.status_code == 503
    assert "secret" not in response.text
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        ready = await client.get("/ready")
        assert ready.status_code == 503
        assert "secret" not in ready.text


@pytest.mark.asyncio
async def test_long_input_is_unknown_not_clean(monkeypatch, artifacts, runtime):
    app = load_app(monkeypatch, artifacts)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/v1/detect/prompt-injection", json={"text": "long"}
        )
        assert response.status_code == 422
        assert response.json()["detected"] is None
        assert (await client.get("/ready")).status_code == 200


@pytest.mark.asyncio
async def test_timeout_keeps_event_loop_responsive_and_limits_running_calls(
    monkeypatch, artifacts, runtime
):
    monkeypatch.setenv("PROMPT_INJECTION_TIMEOUT_SECONDS", "0.05")
    app = load_app(monkeypatch, artifacts)
    import onnxruntime

    entered = threading.Event()
    release = threading.Event()
    calls = []

    def slow(*args):
        calls.append(1)
        entered.set()
        release.wait(3)
        return [np.array([[0.0, 2.0]])]

    monkeypatch.setattr(onnxruntime.InferenceSession, "run", slow)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            first = asyncio.create_task(
                client.post("/v1/detect/prompt-injection", json={"text": "x"})
            )
            await asyncio.wait_for(asyncio.to_thread(entered.wait), 1)
            assert (
                await asyncio.wait_for(client.get("/health"), 0.5)
            ).status_code == 200
            assert (await first).status_code == 503
            assert (
                await client.post("/v1/detect/prompt-injection", json={"text": "x"})
            ).status_code == 503
            assert len(calls) == 1
    finally:
        release.set()


@pytest.mark.asyncio
async def test_incompatible_model_fails_readiness(monkeypatch, artifacts, runtime):
    import onnxruntime

    monkeypatch.setattr(
        onnxruntime.InferenceSession, "run", lambda *args: [np.array([[1.0]])]
    )
    app = load_app(monkeypatch, artifacts)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        assert (await client.get("/ready")).status_code == 503


@pytest.mark.asyncio
@pytest.mark.parametrize("broken", ["missing", "labels"])
async def test_real_detector_unavailable_without_fallback(
    monkeypatch, artifacts, runtime, broken
):
    if broken == "missing":
        (artifacts / "model.onnx").unlink()
    else:
        (artifacts / "config.json").write_text(
            '{"id2label": {"0": "INJECTION", "1": "SAFE"}}'
        )
    app = load_app(monkeypatch, artifacts)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        assert (await client.get("/health")).status_code == 200
        assert (await client.get("/ready")).status_code == 503
        response = await client.post(
            "/v1/detect/prompt-injection", json={"text": "hello"}
        )
    assert response.status_code == 503
    assert response.json()["mock"] is False
