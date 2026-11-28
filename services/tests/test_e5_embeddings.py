import importlib.util
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

spec = importlib.util.spec_from_file_location(
    "e5_provider",
    Path(__file__).parents[1] / "ml-inference/providers/onnx_embeddings.py",
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class Tokenizer:
    def __init__(self):
        self.texts = None

    def enable_truncation(self, max_length):
        self.max_length = max_length

    def token_to_id(self, token):
        return {"[PAD]": 7}.get(token)

    def encode_batch(self, texts):
        self.texts = texts
        return [
            SimpleNamespace(ids=[1, 2], attention_mask=[1, 1]),
            SimpleNamespace(ids=[3], attention_mask=[1]),
        ]


class Session:
    def get_inputs(self):
        return [
            SimpleNamespace(name=n)
            for n in ("input_ids", "attention_mask", "token_type_ids")
        ]

    def get_outputs(self):
        return [SimpleNamespace(name=n) for n in ("pooler_output", "last_hidden_state")]

    def run(self, _, feeds):
        self.feeds = feeds
        hidden = np.zeros((2, 2, 384), dtype=np.float32)
        hidden[0, 0, 0] = 2
        hidden[0, 1, 1] = 2
        hidden[1, 0, 0] = 3
        hidden[1, 1, 1] = 100
        return [np.ones((2, 384), dtype=np.float32), hidden]


@pytest.mark.asyncio
async def test_e5_query_padding_masked_mean_and_normalization():
    tokenizer, session = Tokenizer(), Session()
    provider = module.OnnxEmbeddingProvider(
        "model.onnx", session=session, tokenizer=tokenizer
    )
    vectors = np.asarray(await provider.embed_batch(["hello", "world"]))
    assert tokenizer.texts == ["query: hello", "query: world"]
    assert tokenizer.max_length == 512
    assert session.feeds["input_ids"].tolist() == [[1, 2], [3, 7]]
    assert session.feeds["attention_mask"].tolist() == [[1, 1], [1, 0]]
    assert vectors.shape == (2, 384)
    np.testing.assert_allclose(vectors[0, :2], [2**-0.5, 2**-0.5], rtol=1e-6)
    np.testing.assert_allclose(vectors[1, :2], [1, 0])
    assert provider.dimension == 384


@pytest.mark.parametrize("path", ["", "missing.onnx"])
def test_real_factory_does_not_fallback(path):
    with pytest.raises((FileNotFoundError, ValueError)):
        module.create_embedding_provider(mode="onnx", model_path=path)


def test_tokenizer_is_required():
    with pytest.raises((FileNotFoundError, ValueError)):
        module.OnnxEmbeddingProvider("model.onnx", session=Session())


def test_mock_remains_available():
    assert module.create_embedding_provider(mode="mock", dimension=32).dimension == 32
