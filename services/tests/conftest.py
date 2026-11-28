"""Shared pytest configuration for service tests.

The gateway is a package (``services/gateway/app``) loaded as ``app``. Adding
its parent directory to ``sys.path`` lets every test module import the same
modules instead of loading ``app.py`` twice under different names.
"""

from __future__ import annotations

import sys
from pathlib import Path

GATEWAY_DIR = Path(__file__).resolve().parents[1] / "gateway"
TESTS_DIR = Path(__file__).resolve().parent
for path in (GATEWAY_DIR, TESTS_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))
