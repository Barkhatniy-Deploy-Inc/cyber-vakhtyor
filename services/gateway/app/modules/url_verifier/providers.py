from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class ThreatVerdict:
    verdict: str
    reason: str = ""


class MockThreatIntelProvider:
    """Deterministic offline reputation stub; it is not real threat intel."""

    mock = True
    mode = "mock"
    detail = "Deterministic offline reputation stub, not real threat intelligence"
    malicious_hosts = frozenset(
        {"malware.testing.google.test", "phishing.demo.local", "evil-exfil.test"}
    )

    async def check_batch(
        self, urls: Iterable[str], timeout_ms: int = 200
    ) -> dict[str, ThreatVerdict]:
        result = {}
        for url in urls:
            host = url.split("/", 3)[2].split(":", 1)[0].lower() if "://" in url else ""
            result[url] = (
                ThreatVerdict("malicious", "threat_intel_match")
                if host in self.malicious_hosts
                else ThreatVerdict("safe", "mock_safe")
            )
        return result
