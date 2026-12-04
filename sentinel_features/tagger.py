"""Rule-based attack-family tag. A display heuristic, NOT a model output.

Runs on the same decoded text as the features. Returns the first family that
matches in a fixed priority order, "other" for anomalous requests with no
recognised pattern, and None for requests the model considers normal.
"""

from __future__ import annotations

from . import patterns as p
from .normalize import decode_component

ATTACK_TAGS = ("sqli", "xss", "traversal", "cmd_injection", "other")


def suspected_family(path: str, params: str) -> str | None:
    lpath = decode_component(path or "/", plus_as_space=False)[0].lower()
    lparams = decode_component(params or "", plus_as_space=True)[0].lower()

    if p.SQL_KEYWORDS.search(lparams):
        return "sqli"
    if p.XSS.search(lparams) or p.XSS.search(lpath):
        return "xss"
    if p.CMD_INJECTION.search(lparams):
        return "cmd_injection"
    if p.TRAVERSAL.search(lparams) or p.TRAVERSAL.search(lpath):
        return "traversal"
    return None


def attack_tag(path: str, params: str, predicted_label: str) -> str | None:
    """Tag shown in the dashboard. Only anomalous predictions get one."""
    if predicted_label != "anomalous":
        return None
    return suspected_family(path, params) or "other"
