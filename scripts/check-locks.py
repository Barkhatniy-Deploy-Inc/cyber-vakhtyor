#!/usr/bin/env python3
"""Compare explicitly pinned direct requirements with service lock entries offline."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVICES = ('gateway', 'ml-inference')
PIN = re.compile(r'([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)==([A-Za-z0-9][A-Za-z0-9.!+_-]*)')
HASH = re.compile(r'--hash=sha256:[0-9a-fA-F]{64}')


def parse(path, lock):
    entries = {}
    errors = []
    pending = ''
    start = 0
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except (OSError, UnicodeError) as exc:
        return {}, [f'{path}: {exc}']
    for number, line in enumerate(lines, 1):
        text = line.strip()
        if not text or text.startswith('#'):
            continue
        if not pending:
            start = number
        continuation = text.endswith('\\')
        pending += (' ' if pending else '') + (text[:-1].strip() if continuation else text)
        if continuation:
            continue
        tokens = pending.split()
        match = PIN.fullmatch(tokens[0]) if tokens else None
        valid_hashes = lock and all(HASH.fullmatch(token) for token in tokens[1:])
        if not match or (len(tokens) > 1 and not valid_hashes):
            errors.append(f'{path}:{start}: unsupported requirement: {pending}')
        else:
            name = re.sub(r'[-_.]+', '-', match.group(1)).lower()
            if name in entries:
                errors.append(f'{path}:{start}: duplicate package {name}')
            else:
                entries[name] = match.group(2)
        pending = ''
    if pending:
        errors.append(f'{path}:{start}: unfinished continuation')
    if not entries:
        errors.append(f'{path}: no supported requirements')
    return entries, errors


def check_service(directory):
    requirements, errors = parse(directory / 'requirements.txt', False)
    locked, lock_errors = parse(directory / 'requirements.lock', True)
    errors.extend(lock_errors)
    for name, version in requirements.items():
        if name not in locked:
            errors.append(f'{directory}: {name}=={version} missing from lock')
        elif locked[name] != version:
            errors.append(f'{directory}: {name}=={version} differs from lock {locked[name]}')
    return errors


def main():
    failed = False
    for service in SERVICES:
        errors = check_service(ROOT / 'services' / service)
        if errors:
            failed = True
            for error in errors:
                print(error, file=sys.stderr)
        else:
            print(f'{service}: direct pins match lock')
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
