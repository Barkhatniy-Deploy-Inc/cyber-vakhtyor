from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit


@dataclass(frozen=True)
class ExtractedURL:
    raw: str
    normalized: str
    start: int
    end: int
    kind: str


@dataclass(frozen=True)
class LocalCheckResult:
    verdict: str
    reason: str


_MARKDOWN = re.compile(r"(!?)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_HTML = re.compile(r"(?:href|src)\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_PLAIN = re.compile(r"https?://[^\s<>\"'\)\]]+")
_TRAILING = ".,;:!?"


def normalize_url(raw: str) -> str:
    parts = urlsplit(raw)
    return urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, "")
    )


def extract_urls(text: str) -> list[ExtractedURL]:
    found: list[ExtractedURL] = []
    occupied: list[tuple[int, int]] = []

    def add(raw: str, start: int, end: int, kind: str) -> None:
        raw = raw.rstrip(_TRAILING)
        end = start + len(raw)
        if any(
            start < other_end and end > other_start
            for other_start, other_end in occupied
        ):
            return
        occupied.append((start, end))
        found.append(ExtractedURL(raw, normalize_url(raw), start, end, kind))

    for match in _MARKDOWN.finditer(text):
        add(
            match.group(2),
            match.start(2),
            match.end(2),
            "markdown_image" if match.group(1) else "markdown_link",
        )
    for match in _HTML.finditer(text):
        add(match.group(1), match.start(1), match.end(1), "html")
    for match in _PLAIN.finditer(text):
        add(match.group(), match.start(), match.end(), "plain")
    return sorted(found, key=lambda item: item.start)


def check_local_rules(item: ExtractedURL, policy: Any) -> LocalCheckResult:
    parts = urlsplit(item.normalized)
    scheme = parts.scheme.lower()
    if scheme in {"javascript", "vbscript"} or (
        scheme == "data" and parts.path.lower().startswith("text/html")
    ):
        return LocalCheckResult("malicious", "dangerous_scheme")
    if scheme not in {"http", "https"}:
        return LocalCheckResult("unknown", "unsupported_scheme")
    host = parts.hostname or ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address and (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
    ):
        return LocalCheckResult("malicious", "ssrf_private_ip")
    allowed = {str(value).lower() for value in getattr(policy, "allowed_domains", [])}
    denied = {str(value).lower() for value in getattr(policy, "denied_domains", [])}
    if host.lower() in denied:
        return LocalCheckResult("malicious", "denylisted_domain")
    if host.lower() in allowed:
        return LocalCheckResult("safe", "allowlisted_domain")
    if item.kind == "markdown_image" and (parts.query or len(parts.path) > 64):
        return LocalCheckResult("malicious", "markdown_image_exfiltration")
    return LocalCheckResult("unknown", "requires_reputation_check")
