# Synthetic ONNX CPU infrastructure check

`synthetic.onnx` is a 150-byte arithmetic graph created for this project:
it multiplies a three-element float vector by two. It contains no trained
weights or third-party model and is not a security, embedding, or detection
model. The graph was generated with ONNX helper APIs, opset 13, IR version 8.
ONNX Runtime is a separate MIT-licensed dependency.

The default `ML_INFERENCE_MODE=mock` preserves the mock endpoints and needs no
model mount. For the ONNX infrastructure check the fixture is supplied outside
the image as a read-only bind at `/models/synthetic.onnx`. Run
`python3 scripts/integration/onnx_fixture.py` from the repository; it uses a
separate Compose override, an isolated project and sets `ML_INFERENCE_MODE=onnx`
and `ONNX_MODEL_PATH=/models/synthetic.onnx`. `GET /ready` runs the configured model on
`CPUExecutionProvider` with input `[1,2,3]`; it reports 503 if the path,
runtime, provider, graph, or output is invalid. `POST /v1/onnx/check` runs
the same check. `/health` remains a liveness check. Both existing inference
endpoints remain explicitly mock even in ONNX mode. No fallback to mock is
performed on ONNX errors. This interface only supports the fixture's named
inputs, output and expected arithmetic result, not arbitrary ONNX models.
Failure responses include a fixed `category` such as `model_path_invalid`,
`model_load_failed`, `runtime_unavailable`, `cpu_provider_unavailable`,
`inference_failed`, or `unexpected_output`. They never include model paths or
exception messages. Unknown failures are reported as `internal_error`.
