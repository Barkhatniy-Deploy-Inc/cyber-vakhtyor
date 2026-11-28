"""Small, dependency-free mathematical validators used by PII detectors.

The functions in this module are pure and intentionally tolerant about input
formatting: separators are ignored where a detector has already extracted a
candidate. They never raise for malformed input and never return or log the
original value.
"""

from __future__ import annotations

import math
from collections import Counter

__all__ = [
    "is_valid_inn",
    "is_valid_luhn",
    "is_valid_snils",
    "shannon_entropy",
]


def _digits_only(value: str) -> str:
    return "".join(char for char in value if char.isdigit())


def is_valid_luhn(digits: str) -> bool:
    """Return ``True`` for a 13-19 digit string passing the Luhn checksum."""

    value = _digits_only(digits)
    if not 13 <= len(value) <= 19:
        return False

    total = 0
    parity = len(value) % 2
    for index, char in enumerate(value):
        digit = ord(char) - ord("0")
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def is_valid_snils(digits: str) -> bool:
    """Validate an 11 digit Russian SNILS number.

    The first nine digits form the number and the last two digits are the
    checksum. Numbers at or below ``001001998`` were issued before the checksum
    procedure was introduced and are accepted only with checksum ``00``.
    """

    value = _digits_only(digits)
    if len(value) != 11:
        return False

    number = int(value[:9])
    checksum = int(value[9:])
    if number <= 1_001_998:
        return checksum == 0

    weight_sum = sum((9 - index) * int(value[index]) for index in range(9))
    if weight_sum < 100:
        expected = weight_sum
    elif weight_sum in (100, 101):
        expected = 0
    else:
        expected = weight_sum % 101
        if expected == 100:
            expected = 0
    return checksum == expected


def _inn_checksum(value: str, weights: tuple[int, ...]) -> int:
    total = sum(int(digit) * weight for digit, weight in zip(value, weights))
    return total % 11 % 10


def is_valid_inn(digits: str) -> bool:
    """Validate a Russian INN with 10 or 12 digits."""

    value = _digits_only(digits)
    if len(value) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        return _inn_checksum(value, weights) == int(value[9])
    if len(value) == 12:
        first_weights = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        second_weights = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        return _inn_checksum(value[:10], first_weights) == int(
            value[10]
        ) and _inn_checksum(value[:11], second_weights) == int(value[11])
    return False


def shannon_entropy(value: str) -> float:
    """Return Shannon entropy in bits per character (``0.0`` for empty input)."""

    if not value:
        return 0.0
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in Counter(value).values()
    )
