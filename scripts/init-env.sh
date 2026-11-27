#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ -e .env ]; then
  echo '.env already exists; leaving it unchanged.'
else
  # noclobber also protects an .env created concurrently.
  (set -C; umask 077; cat .env.example > .env)
  echo 'Created .env from .env.example.'
fi
