# Python dependency locks

This repository keeps one generated lock per service:

- `services/gateway/requirements.lock`
- `services/ml-inference/requirements.lock`

The locks target Python 3.12 and are generated from the corresponding
`requirements.txt` with `pip-tools` and `--generate-hashes`. Every resolved
requirement has an exact version and hashes for the published distributions;
platform selection is still performed by pip, so the same lock supports Linux
`amd64` and `arm64` when PyPI publishes a matching wheel (including the native
`onnxruntime` and NumPy wheels). Hashes are intentionally not reduced to one
architecture: retaining all valid hashes is required for a portable lock.

## Regenerate

Run from the repository root in a Python 3.12 environment (the command below
uses the pinned tool version used for the current files):

```sh
python3.12 -m pip install --upgrade 'pip-tools==7.7.0'
pip-compile --generate-hashes --strip-extras \
  --output-file services/gateway/requirements.lock \
  services/gateway/requirements.txt
pip-compile --generate-hashes --strip-extras \
  --output-file services/ml-inference/requirements.lock \
  services/ml-inference/requirements.txt
```

Regeneration requires network access to the configured package index and may
change transitive versions as upstream releases change. Review the diff and
run the checks below; do not hand-edit generated locks.

## Offline direct-pin drift check

Run from the repository root, without network access or third-party packages:

```sh
python3.12 scripts/check-locks.py
python3.12 -m unittest discover -s scripts/lock-tests -v
```

The checker compares the exact version strings of direct `name==version` pins
against each lock, normalizing package names. It rejects duplicates, empty
files, unsupported syntax, markers, extras and include directives rather than
silently skipping them. It accepts the generated lock's hash continuations but
does not verify artifact hashes, resolve transitive dependencies, detect
removed direct requirements that remain transitively, or establish that the
lock is up to date with upstream. Run pip's hash-verified installation and
`pip check` separately. For new requirement syntax, extend and test the checker
before relying on it.

## Install and audit checks

The current Dockerfiles still install `requirements.txt`, not these new lock
files. Until an explicitly authorized Dockerfile/CI change integrates them,
these commands are for a consumer or a local verification. Run the installation
checks on Linux Python 3.12; a macOS or Windows environment is not evidence of
Linux wheel availability:

```sh
python3.12 -m venv .venv-lock-check
. .venv-lock-check/bin/activate
python -m pip install --upgrade pip
python -m pip install --only-binary=:all: --require-hashes -r services/gateway/requirements.lock
python -m pip install 'pip-audit==2.10.1'
pip-audit -r services/gateway/requirements.lock
pip-audit -r services/ml-inference/requirements.lock
deactivate
python3.12 -m venv .venv-ml-lock-check
. .venv-ml-lock-check/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r services/ml-inference/requirements.lock
python -m pip check
deactivate
```

For each service Dockerfile, using its existing service directory as build
context, replace `COPY requirements.txt .` with `COPY requirements.lock .`
and replace `pip install --no-cache-dir -r requirements.txt` with
`pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.lock`.
Rebuild and test each image on both target architectures; this change is not
applied here. `--only-binary=:all:` prevents unpinned build dependencies from
being used for an sdist.

For verification on both target architectures, run on a Docker engine with
support for both platforms (native runners or configured emulation). Use the
same pinned base-image digest as the Dockerfiles for image-equivalent checks:

```sh
docker run --rm --platform linux/amd64 -v "$PWD:/work" -w /work python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b \
  sh -euxc 'python -m pip install --only-binary=:all: --require-hashes -r services/gateway/requirements.lock'
docker run --rm --platform linux/arm64 -v "$PWD:/work" -w /work python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b \
  sh -euxc 'python -m pip install --only-binary=:all: --require-hashes -r services/gateway/requirements.lock'
docker run --rm --platform linux/amd64 -v "$PWD:/work" -w /work python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b \
  sh -euxc 'python -m pip install --only-binary=:all: --require-hashes -r services/ml-inference/requirements.lock'
docker run --rm --platform linux/arm64 -v "$PWD:/work" -w /work python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b \
  sh -euxc 'python -m pip install --only-binary=:all: --require-hashes -r services/ml-inference/requirements.lock'
```

In CI, run `python3.12 scripts/check-locks.py` and audit the locks, not
`requirements.txt` (in a separate tools environment, with network access):

```sh
python -m pip install 'pip-audit==2.10.1'
pip-audit -r services/gateway/requirements.lock
pip-audit -r services/ml-inference/requirements.lock
```

The CI change has not been made here. These checks install packages only; they do not download or execute a model.
`pip-audit` reports against its vulnerability database and may require network
access. A clean audit is time-dependent and is not a guarantee that a package
is safe.

## Limitations

- Adding lock files alone does not make Docker builds reproducible because the
  existing Dockerfiles copy and install `requirements.txt`; integration must
  replace that input with the service lock and use `--require-hashes`.
- A single cross-platform hash lock cannot guarantee availability if a future
  release removes a wheel for one architecture. In that case regenerate with
  compatible versions or maintain platform-specific lock sets.
- `onnxruntime==1.19.2` is the non-GPU package; select `CPUExecutionProvider`
  explicitly for CPU inference. Additional providers may be listed. Wheel
  availability and runtime compatibility must be verified on both Linux
  architectures. No model is included or fetched by this lock.
- The lock captures Python package artifacts, not the base image digest,
  operating-system packages, pip itself, or external model files.
