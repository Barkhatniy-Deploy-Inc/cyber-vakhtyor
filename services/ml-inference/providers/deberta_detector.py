"""Local ONNX Runtime CPU prompt-injection detector."""

import json
import math
import threading
from pathlib import Path
from typing import Any


class DetectorUnavailable(Exception):
    pass


class InputTooLong(Exception):
    pass


class DebertaPromptInjectionDetector:
    mock = False
    mode = "enforced"
    model_name = "protectai/deberta-v3-base-prompt-injection-v2"
    detail = "Local DeBERTa ONNX CPU detector; labels 0=SAFE, 1=INJECTION"

    def __init__(
        self,
        model_path: str,
        tokenizer_path: str,
        config_path: str,
        threshold: float,
        max_concurrency: int = 2,
    ):
        self.threshold = threshold
        self._error = ""
        self._session: Any = None
        self._tokenizer: Any = None
        self._runtime_failed = False
        self._concurrency = threading.BoundedSemaphore(max_concurrency)
        try:
            config = json.loads(Path(config_path).read_text())
            labels = {
                str(key): str(value).upper()
                for key, value in config.get("id2label", {}).items()
            }
            if labels != {"0": "SAFE", "1": "INJECTION"}:
                raise ValueError("invalid_label_metadata")
            if not Path(model_path).is_file() or not Path(tokenizer_path).is_file():
                raise FileNotFoundError("model_or_tokenizer_missing")
            import onnxruntime as ort

            if "CPUExecutionProvider" not in ort.get_available_providers():
                raise RuntimeError("cpu_provider_unavailable")
            self._session = ort.InferenceSession(
                model_path, providers=["CPUExecutionProvider"]
            )
            if self._session.get_providers() != ["CPUExecutionProvider"]:
                raise RuntimeError("cpu_provider_unavailable")
            from tokenizers import Tokenizer

            self._tokenizer = Tokenizer.from_file(tokenizer_path)
            self._tokenizer.no_truncation()
            self.detect("readiness check")
        except Exception as exc:  # noqa: BLE001 - readiness must fail closed
            self._error = self._safe_error(exc)

    @staticmethod
    def _safe_error(exc: Exception) -> str:
        text = str(exc)
        for category in (
            "invalid_label_metadata",
            "model_or_tokenizer_missing",
            "cpu_provider_unavailable",
        ):
            if category in text:
                return category
        return "model_load_failed"

    @property
    def ready(self) -> bool:
        return not self._error and not self._runtime_failed

    @property
    def error(self) -> str:
        return self._error or ("inference_failed" if self._runtime_failed else "")

    def mark_runtime_failed(self) -> None:
        self._runtime_failed = True

    def detect(self, text: str) -> tuple[bool, float]:
        if not self.ready:
            raise DetectorUnavailable(self.error)
        if not self._concurrency.acquire(blocking=False):
            raise DetectorUnavailable("detector_busy")
        try:
            if not self.ready:
                raise DetectorUnavailable(self.error)
            encoded = self._tokenizer.encode(text)
            if len(encoded.ids) > 512:
                raise InputTooLong("input_too_long")
            inputs = {
                "input_ids": _array([encoded.ids]),
                "attention_mask": _array([encoded.attention_mask]),
            }
            input_names = {item.name for item in self._session.get_inputs()}
            if "token_type_ids" in input_names:
                inputs["token_type_ids"] = _array([encoded.type_ids])
            logits = self._session.run([self._session.get_outputs()[0].name], inputs)[
                0
            ][0]
            if len(logits) != 2 or not all(
                math.isfinite(float(value)) for value in logits
            ):
                raise DetectorUnavailable("invalid_model_output")
            maximum = max(float(value) for value in logits)
            probabilities = [math.exp(float(value) - maximum) for value in logits]
            total = sum(probabilities)
            score = probabilities[1] / total
            return score >= self.threshold, score
        finally:
            self._concurrency.release()


def _array(value: list[list[int]]):
    import numpy as np

    return np.asarray(value, dtype=np.int64)
