"""Cyber-Vakhtyor gateway application package.

The application factory lives in :mod:`app.main`; attribute access is lazy so
importing a schema or module does not create HTTP/Redis clients.
"""

from __future__ import annotations

from typing import Any

__all__ = ["GatewayServices", "GatewaySettings", "app", "create_app"]


def __getattr__(name: str) -> Any:
    if name == "app":
        from .main import app as application

        return application
    if name == "create_app":
        from .main import create_app

        return create_app
    if name == "GatewayServices":
        from .main import GatewayServices

        return GatewayServices
    if name == "GatewaySettings":
        from .config import GatewaySettings

        return GatewaySettings
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
