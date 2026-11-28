#!/usr/bin/env python3
"""Download the small ONNX/tokenizer manifest for ProtectAI's DeBERTa model."""
import argparse
import hashlib
import os
import sys
import urllib.request
from pathlib import Path

MODEL = 'protectai/deberta-v3-base-prompt-injection-v2'
REVISION = '90c9989b1a342275dd0d1a95aad283c04e075671'
BASE = f'https://huggingface.co/{MODEL}/resolve/{REVISION}/'
FILES = {
    'onnx/added_tokens.json': (23, 'dc046d04c9b0ada7ae6f1dc89c465801799acdf0c9a6aab8c15a1b2d5ca4e91f'),
    'onnx/config.json': (1014, '3093743035223c46b1497a72e939e56fa0a50afbd7bafbf7eb8aad060b8d23f8'),
    'onnx/model.onnx': (738563188, 'f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c'),
    'onnx/special_tokens_map.json': (970, 'b2f1b2f15f29a6b6d9d6ea4eca1675d2c231a71477f151d48f79cc83a625ba21'),
    'onnx/spm.model': (2464616, 'c679fbf93643d19aab7ee10c0b99e460bdbc02fedf34b92b05af343b4af586fd'),
    'onnx/tokenizer.json': (8648886, '752fe5f0d5678ad563e1bd2ecc1ddf7a3ba7e2024d0ac1dba1a72975e26dff2f'),
    'onnx/tokenizer_config.json': (1392, '77d3dd1a9c30397a06545251ed9274bd92e4a85feb98497eeed50c920f962274'),
}


def download(url, destination, expected_size, expected_sha256):
    destination = Path(destination)
    if destination.is_symlink():
        raise RuntimeError(f'Refusing existing symlink: {destination}')
    if destination.exists():
        actual = sha256(destination)
        if destination.stat().st_size == expected_size and actual == expected_sha256:
            print(f'Skip verified file: {destination}')
            return
        raise RuntimeError(f'Refusing to overwrite existing unknown file: {destination}')
    part = destination.with_name(destination.name + '.part')
    meta = part.with_name(part.name + '.meta')
    destination.parent.mkdir(parents=True, exist_ok=True)
    if part.is_symlink() or meta.is_symlink():
        raise RuntimeError(f'Refusing existing symlink: {part} or {meta}')
    if part.exists():
        if not meta.exists() or meta.read_text() != f'{expected_size} {expected_sha256}\n':
            raise RuntimeError(f'Refusing to resume unknown partial file: {part}')
        offset = part.stat().st_size
        if offset > expected_size:
            raise RuntimeError(f'Partial file is larger than expected: {part}')
    elif meta.exists():
        if meta.read_text() != f'{expected_size} {expected_sha256}\n':
            raise RuntimeError(f'Refusing unknown orphan metadata: {meta}; delete only {meta} manually if intended')
        offset = 0
        try:
            with part.open('xb'):
                pass
        except FileExistsError:
            raise RuntimeError(f'Refusing to replace existing partial file: {part}')
    else:
        offset = 0
        with meta.open('x') as stream:
            stream.write(f'{expected_size} {expected_sha256}\n')
        with part.open('xb'):
            pass
    request = urllib.request.Request(url)
    if offset:
        request.add_header('Range', f'bytes={offset}-')
    print(f'Downloading {url} -> {destination} ({offset}/{expected_size} bytes)')
    if offset < expected_size:
        with urllib.request.urlopen(request) as response:
            if offset and (response.status != 206 or response.headers.get('Content-Range') != f'bytes {offset}-{expected_size - 1}/{expected_size}'):
                raise RuntimeError('Server did not honor the requested byte range; partial file preserved')
            with part.open('ab') as output:
                while chunk := response.read(1024 * 1024):
                    output.write(chunk)
    if part.stat().st_size != expected_size or sha256(part) != expected_sha256:
        raise RuntimeError(f'SHA-256 or size verification failed for {part}; it was not published. To retry, manually delete only {part} and {meta}; nothing was deleted automatically')
    os.link(part, destination)
    part.unlink()
    meta.unlink()
    print(f'Installed verified file: {destination}')


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=f'Download {MODEL} ONNX model and tokenizer (~750 MB). Revision: {REVISION}.', epilog='Pinned manifest: ' + '; '.join(f'{name}: {size} bytes SHA-256 {digest}' for name, (size, digest) in FILES.items()) + '. LFS SHA-256 and sizes: https://huggingface.co/api/models/' + MODEL + '/revision/' + REVISION + '?blobs=true; ordinary Git files: SHA-256 calculated from revision-pinned content (API provides Git blob IDs).')
    parser.add_argument('--output', type=Path, default=Path(__file__).resolve().parents[1] / 'models/deberta-v3-base-prompt-injection-v2', help='output directory (default: models/deberta-v3-base-prompt-injection-v2; the integrator must add models/ to .gitignore)')
    args = parser.parse_args(argv)
    print(f'Model: {MODEL}\nFixed revision: {REVISION}\nFiles: {", ".join(FILES)}')
    for name, (size, digest) in FILES.items():
        download(BASE + name, args.output / name, size, digest)


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, urllib.error.URLError) as error:
        print(f'Error: {error}', file=sys.stderr)
        raise SystemExit(1)
