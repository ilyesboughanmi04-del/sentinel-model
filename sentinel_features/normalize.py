"""Decoding and parsing shared by training and inference.

All feature extraction works on *decoded* text. Next.js re-encodes URLs before
MiniShop's code sees them (`'` -> %27, space -> +), while CSIC stores them as
they were sent, so encoding-level differences must not reach the model.
"""

from __future__ import annotations

import re
from urllib.parse import unquote, unquote_plus

MAX_DECODE_ROUNDS = 3
_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")


def _unquote(value: str, *, plus_as_space: bool) -> str:
    """UTF-8 percent-decoding with a Latin-1 fallback.

    MiniShop (browsers) encode non-ASCII text as UTF-8; CSIC 2010 encodes it as
    Latin-1 (%F1 = ñ). Falling back keeps accented letters as letters in both
    sources instead of turning one of them into replacement characters.
    """
    fn = unquote_plus if plus_as_space else unquote
    try:
        return fn(value, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        return fn(value, encoding="latin-1")


def decode_component(value: str, *, plus_as_space: bool) -> tuple[str, int]:
    """Percent-decodes repeatedly (to undo double encoding).

    Returns (decoded text, number of rounds that changed the text).
    """
    current = value
    rounds = 0
    for i in range(MAX_DECODE_ROUNDS):
        # "+" means space only in the first round (form/query encoding).
        if i == 0 and plus_as_space:
            decoded = _unquote(current, plus_as_space=True)
        elif _PERCENT.search(current):
            decoded = _unquote(current, plus_as_space=False)
        else:
            break
        if decoded == current:
            break
        current = decoded
        rounds += 1
    return current, rounds


def split_params(raw_params: str) -> list[tuple[str, str]]:
    """Splits a raw `a=1&b=2` string into (name, value) pairs, each decoded once
    (the double-decoding signal is measured on the whole string separately)."""
    if not raw_params:
        return []
    pairs = []
    for part in raw_params.split("&"):
        if not part:
            continue
        name, _, value = part.partition("=")
        pairs.append(
            (
                _unquote(name, plus_as_space=True),
                decode_component(value, plus_as_space=True)[0],
            )
        )
    return pairs


def params_for(method: str, query: str, body: str | None) -> str:
    """The 'parameters string' the model analyses.

    Training (CSIC): the query for GET, the form body for POST/PUT.
    Inference (MiniShop): bodies are never sent, so it is always the query.
    """
    if method.upper() in {"POST", "PUT", "PATCH"} and body:
        return body
    return query
