"""Backward-compatible entrypoint.

The application lives in :mod:`app.main`. Keep this module so existing
``spec_from_file_location`` loaders and ``uvicorn app:app`` invocations keep
working while the package layout is used by tests and new code.
"""

from __future__ import annotations

import sys
from pathlib import Path

_GATEWAY_DIR = str(Path(__file__).resolve().parent)
if _GATEWAY_DIR not in sys.path:
    sys.path.insert(0, _GATEWAY_DIR)

from app.config import GatewaySettings
from app.main import GatewayServices, app, create_app

__all__ = ["GatewayServices", "GatewaySettings", "app", "create_app"]
