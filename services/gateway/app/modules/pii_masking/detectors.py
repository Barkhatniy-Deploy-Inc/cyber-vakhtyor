"""ReDoS-safe detectors for personal data and credentials.

Every detector is a pre-compiled, bounded regular expression.  Ambiguous
candidates (cards, SNILS, INN, passports, phones) additionally pass a checksum,
an entropy threshold, or a context-window check before a :class:`DetectedSpan`
is emitted.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from .validators import (
    is_valid_inn,
    is_valid_luhn,
    is_valid_snils,
    shannon_entropy,
)

PRIVATE_KEY = "PRIVATE_KEY"
DB_URI = "DB_URI"
API_KEY = "API_KEY"
GENERIC_SECRET = "GENERIC_SECRET"
CREDIT_CARD = "CREDIT_CARD"
SNILS = "SNILS"
INN = "INN"
RU_PASSPORT = "RU_PASSPORT"
EMAIL = "EMAIL"
PHONE = "PHONE"
IPV4 = "IPV4"
IPV6 = "IPV6"

SECRET_ENTITY_TYPES = frozenset({PRIVATE_KEY, DB_URI, API_KEY, GENERIC_SECRET})
IP_ENTITY_TYPES = frozenset({IPV4, IPV6})
ALL_ENTITY_TYPES = frozenset(
    {
        PRIVATE_KEY,
        DB_URI,
        API_KEY,
        GENERIC_SECRET,
        CREDIT_CARD,
        SNILS,
        INN,
        RU_PASSPORT,
        EMAIL,
        PHONE,
        IPV4,
        IPV6,
    }
)
# Explicit IP patterns are validated separately from loose phone candidates.
DEFAULT_ENTITY_TYPES = ALL_ENTITY_TYPES

_ENTITY_ALIASES = {
    "email": EMAIL,
    "e_mail": EMAIL,
    "phone": PHONE,
    "tel": PHONE,
    "telephone": PHONE,
    "card": CREDIT_CARD,
    "credit_card": CREDIT_CARD,
    "bank_card": CREDIT_CARD,
    "snils": SNILS,
    "inn": INN,
    "passport": RU_PASSPORT,
    "ru_passport": RU_PASSPORT,
    "passport_rf": RU_PASSPORT,
    "ipv4": IPV4,
    "ipv6": IPV6,
    "private_key": PRIVATE_KEY,
    "pem": PRIVATE_KEY,
    "db_uri": DB_URI,
    "database_uri": DB_URI,
    "database_url": DB_URI,
    "api_key": API_KEY,
    "apikey": API_KEY,
    "jwt": API_KEY,
    "bearer": API_KEY,
    "generic_secret": GENERIC_SECRET,
}

_PRIORITIES = {
    PRIVATE_KEY: 100,
    DB_URI: 95,
    API_KEY: 90,
    GENERIC_SECRET: 80,
    SNILS: 75,
    INN: 74,
    CREDIT_CARD: 70,
    EMAIL: 65,
    RU_PASSPORT: 60,
    PHONE: 50,
    IPV4: 41,
    IPV6: 40,
}


@dataclass(frozen=True)
class DetectedSpan:
    """A half-open ``[start, end)`` interval containing sensitive text."""

    start: int
    end: int
    entity_type: str
    priority: int
    is_secret: bool

    @property
    def length(self) -> int:
        return self.end - self.start


def _span(
    match: re.Match[str],
    entity_type: str,
    *,
    group: int | str = 0,
) -> DetectedSpan:
    return DetectedSpan(
        start=match.start(group),
        end=match.end(group),
        entity_type=entity_type,
        priority=_PRIORITIES[entity_type],
        is_secret=entity_type in SECRET_ENTITY_TYPES,
    )


_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}?PRIVATE KEY-----"
    r"[\s\S]{0,16384}?"
    r"-----END [A-Z0-9 ]{0,40}?PRIVATE KEY-----"
)

_DB_URI_RE = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://"
    r"[^\s:/@]+:[^@\s/]+@[^\s\"'<>]+"
)

_API_KEY_PATTERNS = (
    re.compile(
        r"(?<![A-Za-z0-9_])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}"
        r"(?![A-Za-z0-9_-])"
    ),
    re.compile(
        r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|"
        r"github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])"
    ),
    re.compile(
        r"(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA)"
        r"[A-Z0-9]{16}(?![A-Z0-9])"
    ),
    re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[0-9A-Za-z-]{10,}(?![A-Za-z0-9-])"),
    re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
        r"[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
    ),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
)

_GENERIC_SECRET_RE = re.compile(
    r"(?i)(?P<key>\b(?:"
    r"aws[_-]?secret[_-]?access[_-]?key|"
    r"secret[_-]?access[_-]?key|"
    r"client[_-]?secret|"
    r"private[_-]?key|"
    r"refresh[_-]?token|"
    r"access[_-]?token|"
    r"auth[_-]?token|"
    r"session[_-]?token|"
    r"id[_-]?token|"
    r"api[_-]?key|"
    r"apikey|"
    r"password|passwd|pwd|secret|token"
    r")\b)[\"']?"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<quote>[\"']?)"
    r"(?P<value>[^\s\"',;}{]{12,})"
    r"(?P=quote)"
)

_CREDIT_CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_SNILS_FORMATTED_RE = re.compile(r"(?<!\d)\d{3}-\d{3}-\d{3}[ -]\d{2}(?!\d)")
_SNILS_RAW_RE = re.compile(r"(?<!\d)\d{11}(?!\d)")
_INN_RE = re.compile(r"(?<!\d)(?:\d{12}|\d{10})(?!\d)")
_PASSPORT_RE = re.compile(r"(?<!\d)\d{2}\s?\d{2}\s+\d{6}(?!\d)")
_EMAIL_RE = re.compile(
    r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}(?![\w-])"
)
_PHONE_CANDIDATE_RE = re.compile(
    r"(?<!\d)(?:"
    r"(?:\+7|8)[\s(.-]*\d{3}[\s).-]*\d{3}[- ]?\d{2}[- ]?\d{2}|"
    r"\+\d{1,3}[\s(.-]+\d{2,4}[\s).-]+\d{3,4}[- ]?\d{3,4}"
    r")(?!\d)"
)
_IPV4_RE = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])"
)
_IPV6_CANDIDATE_RE = re.compile(r"(?<![\w:])([0-9A-Fa-f:]{2,45})(?![\w:])")

_VERSION_RE = re.compile(r"\d+(?:\.\d+){2,}")
_DATE_LIKE_RE = re.compile(r"\b\d{4}[-/.]\d{1,2}[-/.]\d{1,2}\b")
_TIME_LIKE_RE = re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?\b")

_INN_CONTEXT = (
    re.compile(r"(?i)(?<![a-zа-я])инн(?![a-zа-я])"),
    re.compile(r"(?i)\binn\b"),
    re.compile(r"(?i)налог"),
)
_SNILS_CONTEXT = (
    re.compile(r"(?i)снилс"),
    re.compile(r"(?i)\bsnils\b"),
    re.compile(r"(?i)страховое свидетельство"),
)
_PASSPORT_CONTEXT = (
    re.compile(r"(?i)паспорт"),
    re.compile(r"(?i)\bсерия\b"),
    re.compile(r"(?i)выдан"),
    re.compile(r"(?i)\bуфмс\b"),
    re.compile(r"(?i)\bpassport\b"),
    re.compile(r"(?i)код подразделения"),
)

_PLACEHOLDER_WORDS = frozenset(
    {
        "changeme",
        "change_me",
        "example",
        "example123",
        "placeholder",
        "dummy",
        "password",
        "secret",
        "token",
        "redacted",
        "todo",
        "null",
        "none",
        "undefined",
    }
)
_MIN_SECRET_LENGTH = 12
_MIN_SECRET_ENTROPY = 3.3
_API_KEY_MARKERS = (
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "akia",
    "asia",
    "agpa",
    "aida",
    "aroa",
    "aipa",
    "anpa",
    "anva",
    "abia",
    "aiza",
    "xox",
    "bearer ",
    "eyj",
)
_GENERIC_SECRET_MARKERS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "api-key",
    "apikey",
    "access_token",
    "access-token",
    "auth_token",
    "client_secret",
    "private_key",
    "private-key",
    "aws_secret_access_key",
)


def normalize_entities(entities: object | None) -> frozenset[str]:
    """Normalize policy entity names and aliases to canonical type names.

    ``None`` enables the default PII/secret set (IP addresses are opt-in).
    An empty iterable disables every detector.  ``"all"`` enables everything,
    while ``"secret"`` and ``"ip"`` enable those groups.
    """

    if entities is None:
        return DEFAULT_ENTITY_TYPES
    if isinstance(entities, str):
        raw_items: list[str] = [
            item.strip() for item in entities.split(",") if item.strip()
        ]
    else:
        try:
            raw_items = [str(item).strip() for item in entities]  # type: ignore[union-attr]
        except TypeError:
            return DEFAULT_ENTITY_TYPES

    if not raw_items:
        return frozenset()

    enabled: set[str] = set()
    for raw in raw_items:
        key = raw.strip().lower().replace("-", "_")
        if key in {"all", "*"}:
            return ALL_ENTITY_TYPES
        if key in {"default", "auto"}:
            enabled.update(DEFAULT_ENTITY_TYPES)
        elif key == "secret":
            enabled.update(SECRET_ENTITY_TYPES)
        elif key == "ip":
            enabled.update(IP_ENTITY_TYPES)
        elif key in _ENTITY_ALIASES:
            enabled.add(_ENTITY_ALIASES[key])
        elif raw.strip().upper() in ALL_ENTITY_TYPES:
            enabled.add(raw.strip().upper())
    return frozenset(enabled)


def _context_matches(
    text: str,
    start: int,
    end: int,
    patterns: tuple[re.Pattern[str], ...],
    *,
    window: int = 50,
) -> bool:
    left = text[max(0, start - window) : start]
    right = text[end : end + window]
    sample = left + "\n" + right
    return any(pattern.search(sample) for pattern in patterns)


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    if lowered in _PLACEHOLDER_WORDS:
        return True
    if lowered.startswith(("your_", "your-", "replace_", "replace-")):
        return True
    if len(set(lowered)) <= 2:
        return True
    return re.fullmatch(r"[xX*._-]+", value) is not None


def _looks_like_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value.strip())
    except ValueError:
        return False
    return True


def _is_phone_candidate(raw: str) -> bool:
    token = raw.strip()
    digits = "".join(char for char in token if char.isdigit())
    if not 10 <= len(digits) <= 15:
        return False
    if _looks_like_ipv4(token) or _VERSION_RE.fullmatch(token):
        return False
    if _DATE_LIKE_RE.search(token) or _TIME_LIKE_RE.search(token):
        return False
    if token.startswith("+"):
        return True
    if len(digits) == 11 and digits[0] in "78":
        return True
    return re.search(r"[\s().-]", token) is not None


def _find_private_keys(text: str) -> list[DetectedSpan]:
    if "-----BEGIN " not in text or "PRIVATE KEY-----" not in text:
        return []
    return [_span(match, PRIVATE_KEY) for match in _PRIVATE_KEY_RE.finditer(text)]


def _find_db_uris(text: str) -> list[DetectedSpan]:
    lowered = text.lower()
    if not any(
        scheme in lowered
        for scheme in (
            "postgres://",
            "postgresql://",
            "mysql://",
            "mongodb://",
            "redis://",
            "amqp://",
        )
    ):
        return []
    spans: list[DetectedSpan] = []
    for match in _DB_URI_RE.finditer(text):
        end = match.end()
        while end > match.start() and text[end - 1] in ".,;:!?)]}>":
            end -= 1
        if end > match.start():
            spans.append(
                DetectedSpan(
                    start=match.start(),
                    end=end,
                    entity_type=DB_URI,
                    priority=_PRIORITIES[DB_URI],
                    is_secret=True,
                )
            )
    return spans


def _find_api_keys(text: str) -> list[DetectedSpan]:
    lowered = text.lower()
    if not any(marker in lowered for marker in _API_KEY_MARKERS) and not re.search(
        r"\b\d{8,10}:", text
    ):
        return []
    spans: list[DetectedSpan] = []
    for pattern in _API_KEY_PATTERNS:
        spans.extend(_span(match, API_KEY) for match in pattern.finditer(text))
    return spans


def _find_generic_secrets(text: str) -> list[DetectedSpan]:
    lowered = text.lower()
    if not any(marker in lowered for marker in _GENERIC_SECRET_MARKERS):
        return []
    spans: list[DetectedSpan] = []
    for match in _GENERIC_SECRET_RE.finditer(text):
        value_start = match.start("value")
        value = match.group("value").rstrip(".,;:)]}>\u00bb")
        if len(value) < _MIN_SECRET_LENGTH:
            continue
        if _is_placeholder(value):
            continue
        if shannon_entropy(value) < _MIN_SECRET_ENTROPY:
            continue
        spans.append(
            DetectedSpan(
                start=value_start,
                end=value_start + len(value),
                entity_type=GENERIC_SECRET,
                priority=_PRIORITIES[GENERIC_SECRET],
                is_secret=True,
            )
        )
    return spans


def _find_credit_cards(text: str) -> list[DetectedSpan]:
    spans: list[DetectedSpan] = []
    for match in _CREDIT_CARD_RE.finditer(text):
        if is_valid_luhn(match.group(0)):
            spans.append(_span(match, CREDIT_CARD))
    return spans


def _find_snils(text: str) -> list[DetectedSpan]:
    spans: list[DetectedSpan] = []
    for match in _SNILS_FORMATTED_RE.finditer(text):
        if is_valid_snils(match.group(0)):
            spans.append(_span(match, SNILS))
    for match in _SNILS_RAW_RE.finditer(text):
        if not is_valid_snils(match.group(0)):
            continue
        if _context_matches(text, match.start(), match.end(), _SNILS_CONTEXT):
            spans.append(_span(match, SNILS))
    return spans


def _find_inn(text: str) -> list[DetectedSpan]:
    spans: list[DetectedSpan] = []
    for match in _INN_RE.finditer(text):
        if not is_valid_inn(match.group(0)):
            continue
        if _context_matches(text, match.start(), match.end(), _INN_CONTEXT):
            spans.append(_span(match, INN))
    return spans


def _find_passports(text: str) -> list[DetectedSpan]:
    spans: list[DetectedSpan] = []
    for match in _PASSPORT_RE.finditer(text):
        if _context_matches(text, match.start(), match.end(), _PASSPORT_CONTEXT):
            spans.append(_span(match, RU_PASSPORT))
    return spans


def _find_emails(text: str) -> list[DetectedSpan]:
    return [_span(match, EMAIL) for match in _EMAIL_RE.finditer(text)]


def _find_phones(text: str) -> list[DetectedSpan]:
    spans: list[DetectedSpan] = []
    for match in _PHONE_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        # Russian SNILS is formatted like a phone candidate; its own detector
        # and checksum/context rules take precedence over generic phone logic.
        if _SNILS_FORMATTED_RE.fullmatch(candidate.strip()):
            continue
        if _is_phone_candidate(candidate):
            spans.append(_span(match, PHONE))
    return spans


def _find_ipv4(text: str) -> list[DetectedSpan]:
    return [_span(match, IPV4) for match in _IPV4_RE.finditer(text)]


def _find_ipv6(text: str) -> list[DetectedSpan]:
    if ":" not in text:
        return []
    spans: list[DetectedSpan] = []
    for match in _IPV6_CANDIDATE_RE.finditer(text):
        candidate = match.group(1)
        if ":" not in candidate:
            continue
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.version == 6:
            spans.append(_span(match, IPV6, group=1))
    return spans


_DETECTORS = (
    (PRIVATE_KEY, _find_private_keys),
    (DB_URI, _find_db_uris),
    (API_KEY, _find_api_keys),
    (GENERIC_SECRET, _find_generic_secrets),
    (CREDIT_CARD, _find_credit_cards),
    (SNILS, _find_snils),
    (INN, _find_inn),
    (RU_PASSPORT, _find_passports),
    (EMAIL, _find_emails),
    (IPV6, _find_ipv6),
    (IPV4, _find_ipv4),
    (PHONE, _find_phones),
)


def detect_spans(
    text: str,
    entities: object | None = None,
) -> list[DetectedSpan]:
    """Detect sensitive spans in ``text``.

    ``entities`` accepts canonical names, lower-case aliases, a comma-separated
    string, or ``None`` for the default entity set.
    """

    if not text:
        return []
    enabled = normalize_entities(entities)
    if not enabled:
        return []

    spans: list[DetectedSpan] = []
    for entity_type, detector in _DETECTORS:
        if entity_type in enabled:
            spans.extend(detector(text))
    return sorted(spans, key=lambda span: (span.start, span.end, span.entity_type))
