"""Tests for the shared feature pipeline (spec §12.3)."""

import json
import math
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "ml-training" / "src"))

from sentinel_features import (  # noqa: E402
    ATTACK_TAGS,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    attack_tag,
    extract_features,
    feature_vector,
    params_for,
    suspected_family,
    telemetry_metrics,
)
from sentinel_features.normalize import decode_component  # noqa: E402

ARTIFACTS = REPO / "backend" / "artifacts"


def test_feature_order_is_fixed_and_unique():
    assert len(FEATURE_NAMES) == len(set(FEATURE_NAMES)) == 20
    assert FEATURE_SCHEMA_VERSION == "f1"
    assert list(extract_features("/", "")) == list(FEATURE_NAMES)


def test_extraction_is_deterministic():
    args = ("/api/search", "q=1%27+OR+%271%27%3D%271&x=%3Cscript%3E")
    assert all(feature_vector(*args) == feature_vector(*args) for _ in range(5))


@pytest.mark.parametrize("path,params", [("", ""), (None, None), ("/", "&&&"), ("/", "=x"), ("/", "a"), ("/%", "q=%zz%")])
def test_missing_and_malformed_values(path, params):
    vec = feature_vector(path, params)
    assert len(vec) == len(FEATURE_NAMES)
    assert all(isinstance(v, float) and math.isfinite(v) for v in vec)


@pytest.mark.parametrize(
    "path,params",
    [("/", ""), ("/products/3", ""), ("/api/search", "q=laptop"), ("/api/search", "q=caf%C3%A9"),
     ("/api/search", "q=caf%E9"), ("/api/search", "q=wireless+mouse"), ("/products", "utm_source=newsletter")],
)
def test_benign_requests_have_no_evidence(path, params):
    assert sum(feature_vector(path, params)) == 0


def test_utf8_and_latin1_accents_decode_to_letters():
    assert decode_component("caf%C3%A9", plus_as_space=True)[0] == "café"  # browsers (UTF-8)
    assert decode_component("caf%E9", plus_as_space=True)[0] == "café"  # CSIC 2010 (Latin-1)


def test_encoding_variants_give_identical_features():
    # Next.js re-encodes what CSIC stores raw; features must not depend on it.
    assert feature_vector("/api/search", "q=1' OR '1'='1") == feature_vector("/api/search", "q=1%27+OR+%271%27%3D%271")
    assert feature_vector("/x", "q=<b>") == feature_vector("/x", "q=%3Cb%3E")


def test_double_encoding_is_detected():
    assert extract_features("/x", "a=%253Cscript%253E")["params_double_encoded"] == 1.0
    assert extract_features("/x", "a=%3Cscript%3E")["params_double_encoded"] == 0.0


@pytest.mark.parametrize(
    "path,params,family",
    [
        ("/api/search", "q=%27+UNION+SELECT+a+FROM+users--", "sqli"),
        ("/api/search", "q=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E", "xss"),
        ("/api/search", "q=x%3Bcat+%2Fetc%2Fpasswd", "cmd_injection"),
        ("/products", "file=..%2F..%2Fetc%2Fpasswd", "traversal"),
        ("/wp-login.php", "", None),
    ],
)
def test_tagger_families(path, params, family):
    assert suspected_family(path, params) == family


def test_attack_tag_only_for_anomalous_predictions():
    assert attack_tag("/api/search", "q=%27+or+1%3D1", "normal") is None
    assert attack_tag("/api/search", "q=%27+or+1%3D1", "anomalous") == "sqli"
    assert attack_tag("/wp-login.php", "", "anomalous") == "other"
    assert set(ATTACK_TAGS) == {"sqli", "xss", "traversal", "cmd_injection", "other"}


def test_params_for_uses_body_only_for_post_like_methods():
    assert params_for("GET", "q=1", "ignored") == "q=1"
    assert params_for("POST", "", "a=1") == "a=1"
    assert params_for("POST", "", "") == ""  # live MiniShop events: bodies are never sent


def test_telemetry_metrics():
    assert telemetry_metrics("/api/search", "q=phone") == {
        "path_length": 11, "query_length": 7, "url_length": 19, "query_parameter_count": 1,
    }
    assert telemetry_metrics("/", "") == {"path_length": 1, "query_length": 0, "url_length": 1, "query_parameter_count": 0}


# ---------------------------------------------------------------------------
# Artifacts
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def artifacts():
    joblib = pytest.importorskip("joblib")
    if not (ARTIFACTS / "model.joblib").exists():
        pytest.skip("artifacts not built")
    meta = json.loads((ARTIFACTS / "model_meta.json").read_text(encoding="utf-8"))
    return joblib.load(ARTIFACTS / "model.joblib"), meta


def test_artifact_schema_matches_code(artifacts):
    model, meta = artifacts
    assert meta["feature_schema_version"] == FEATURE_SCHEMA_VERSION
    assert meta["feature_names"] == list(FEATURE_NAMES)
    assert model.n_features_in_ == len(FEATURE_NAMES)
    assert meta["classes"] == ["normal", "anomalous"]
    assert 0 < meta["threshold"] <= meta["threshold_high"] < 1


def test_artifact_predictions_are_valid_and_monotonic(artifacts):
    model, _ = artifacts
    import numpy as np

    benign = np.array([feature_vector("/", "")])
    attack = np.array([feature_vector("/api/search", "q=%27+UNION+SELECT+a+FROM+users--")])
    p_benign, p_attack = model.predict_proba(benign)[0, 1], model.predict_proba(attack)[0, 1]
    assert 0.0 <= p_benign <= 1.0 and 0.0 <= p_attack <= 1.0
    assert p_attack > p_benign
    # Monotonic: adding evidence never lowers the score.
    for j in range(len(FEATURE_NAMES)):
        more = benign.copy()
        more[0, j] = 3.0
        assert model.predict_proba(more)[0, 1] >= p_benign - 1e-9, FEATURE_NAMES[j]
