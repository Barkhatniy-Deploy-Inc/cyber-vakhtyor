import importlib.util
from pathlib import Path

import numpy as np
import pytest

MODULE_PATH = (
    Path(__file__).parents[1] / "ml-inference" / "providers" / "onnx_embeddings.py"
)
SPEC = importlib.util.spec_from_file_location("embedding_provider", MODULE_PATH)
embedding_module = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(embedding_module)


@pytest.mark.asyncio
async def test_deterministic_embeddings_are_stable_and_normalized():
    provider = embedding_module.DeterministicMockEmbeddingProvider(32)
    one = await provider.embed("same words")
    again = await provider.embed("same words")
    assert one == again
    assert len(one) == 32
    assert np.linalg.norm(one) == pytest.approx(1.0)
    batch = await provider.embed_batch(["same words", "different input"])
    assert batch[0] == one
    assert np.linalg.norm(batch[1]) == pytest.approx(1.0)


def test_factory_uses_deterministic_mock_when_mock_mode_is_explicit():
    provider = embedding_module.create_embedding_provider(mode="mock", model_path="")
    assert provider.mock is True


def test_factory_onnx_missing_path_fails_explicitly(tmp_path):
    with pytest.raises(FileNotFoundError):
        embedding_module.create_embedding_provider(
            mode="onnx", model_path=str(tmp_path / "absent.onnx")
        )
