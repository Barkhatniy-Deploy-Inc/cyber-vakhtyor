"""Low-cost Unicode normalisation and safe payload extraction."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field


@dataclass(frozen=True)
class NormalizedPayload:
    text: str
    decoded_fragments: list[str] = field(default_factory=list)
    hidden_chars_count: int = 0
    homoglyph_obfuscation: bool = False


_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){10,}(?![0-9a-fA-F])")
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "А": "A",
        "Е": "E",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Х": "X",
        "У": "Y",
    }
)
_WORD = re.compile(r"[a-zа-яё]+", re.IGNORECASE)


def _decode(fragment: str, kind: str) -> str | None:
    try:
        raw = (
            base64.b64decode(fragment, validate=True)
            if kind == "b64"
            else bytes.fromhex(fragment)
        )
        text = raw.decode("utf-8")
    except (ValueError, UnicodeError, binascii.Error):
        return None
    if text and sum(ch.isprintable() or ch.isspace() for ch in text) / len(text) >= 0.8:
        return text
    return None


def normalize_and_extract(text: str) -> NormalizedPayload:
    hidden = sum(unicodedata.category(ch) == "Cf" for ch in text)
    cleaned = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    cleaned = unicodedata.normalize("NFKC", cleaned)
    homoglyph = False

    def normalize_token(match: re.Match[str]) -> str:
        nonlocal homoglyph
        token = match.group()
        has_latin = bool(re.search(r"[a-z]", token, re.IGNORECASE))
        has_cyrillic = bool(re.search(r"[а-яё]", token, re.IGNORECASE))
        if has_latin and has_cyrillic:
            homoglyph = True
            return token.translate(_HOMOGLYPHS).casefold()
        return token.casefold()

    normal = _WORD.sub(normalize_token, cleaned)
    normal = normal.casefold()
    fragments: list[str] = []
    for match in _B64.finditer(cleaned):
        value = _decode(match.group(), "b64")
        if value:
            fragments.append(value.casefold())
    for match in _HEX.finditer(cleaned):
        value = _decode(match.group(), "hex")
        if value:
            fragments.append(value.casefold())
    return NormalizedPayload(normal, fragments, hidden, homoglyph)
