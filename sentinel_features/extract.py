"""Feature schema f1: the only feature definition used by training and by the API.

Design rule: every feature is *evidence of an attack technique*, never a
description of what normal traffic looks like for one application. Without
this rule a model trained on CSIC 2010 learns CSIC's forms (value lengths,
parameter counts, Spanish text) and flags all MiniShop traffic as anomalous.

Excluded on purpose:
- path identity, parameter names, parameter count, value length distribution;
- HTTP method, content type and body size: CSIC's normal POSTs always carry
  a body, while MiniShop never sends one (bodies are not collected).
Those values are kept as telemetry only.
"""

from __future__ import annotations

from collections import Counter

from . import patterns as p
from .normalize import decode_component, split_params

FEATURE_SCHEMA_VERSION = "f1"

FEATURE_NAMES: tuple[str, ...] = (
    # path
    "path_backup_ext",
    "path_exec_ext",
    "path_file_then_path",
    "path_probe_word",
    "path_special_char_count",
    "path_traversal",
    "path_is_long",
    "path_double_encoded",
    # parameters
    "param_duplicate_names",
    "param_name_anomalies",
    "long_value_count",
    "value_attack_char_count",
    "params_double_encoded",
    "sql_keyword_count",
    "sql_meta_count",
    "xss_pattern_count",
    "traversal_pattern_count",
    "cmd_injection_count",
    "crlf_count",
    "control_char_count",
)

LONG_VALUE = 100  # characters; overflow-style payloads


def extract_features(path: str, params: str) -> dict[str, float]:
    """Computes feature schema f1.

    path   raw request path (may be percent-encoded)
    params raw parameters string: the query, or the form body during training
    """
    path = path or "/"
    params = params or ""

    dpath, path_rounds = decode_component(path, plus_as_space=False)
    lpath = dpath.lower()

    dparams, params_rounds = decode_component(params, plus_as_space=True)
    lparams = dparams.lower()

    pairs = split_params(params)
    names = [n.lower() for n, _ in pairs]
    values = [v for _, v in pairs]

    features = {
        "path_backup_ext": float(bool(p.BACKUP_EXT.search(lpath))),
        "path_exec_ext": float(bool(p.EXEC_EXT.search(lpath))),
        "path_file_then_path": float(bool(p.FILE_THEN_PATH.search(lpath))),
        "path_probe_word": float(bool(p.PROBE_WORDS.search(lpath))),
        "path_special_char_count": float(sum(1 for c in lpath if not p.PATH_ALLOWED.match(c))),
        "path_traversal": float(bool(p.TRAVERSAL.search(lpath))),
        "path_is_long": float(len(dpath) > LONG_VALUE),
        "path_double_encoded": float(path_rounds >= 2),
        "param_duplicate_names": float(sum(c - 1 for c in Counter(names).values() if c > 1)),
        "param_name_anomalies": float(sum(1 for n in names if n and not p.PARAM_NAME_ALLOWED.match(n))),
        "long_value_count": float(sum(1 for v in values if len(v) > LONG_VALUE)),
        "value_attack_char_count": float(sum(len(p.ATTACK_CHARS.findall(v)) for v in values)),
        "params_double_encoded": float(params_rounds >= 2),
        "sql_keyword_count": float(len(p.SQL_KEYWORDS.findall(lparams))),
        "sql_meta_count": float(len(p.SQL_META.findall(lparams))),
        "xss_pattern_count": float(len(p.XSS.findall(lparams))),
        "traversal_pattern_count": float(len(p.TRAVERSAL.findall(lparams))),
        "cmd_injection_count": float(len(p.CMD_INJECTION.findall(lparams))),
        "crlf_count": float(len(p.CRLF.findall(dparams))),
        "control_char_count": float(len(p.CONTROL.findall(dparams)) + len(p.CONTROL.findall(dpath))),
    }
    assert tuple(features) == FEATURE_NAMES
    return features


def feature_vector(path: str, params: str) -> list[float]:
    """Features in the fixed FEATURE_NAMES order."""
    f = extract_features(path, params)
    return [f[name] for name in FEATURE_NAMES]
