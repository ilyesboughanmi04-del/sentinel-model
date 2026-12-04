"""Model loading, feature extraction and risk policy.

Artifacts are loaded only from the configured MODEL_DIR inside the image;
the API never loads user-supplied model files.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np

from sentinel_features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, attack_tag, extract_features


class ModelLoadError(Exception):
    pass


@dataclass(frozen=True)
class Prediction:
    label: str
    anomaly_score: float
    confidence: float
    threshold: float
    risk_level: str
    attack_tag: str | None
    features: dict[str, float]
    model_version: str
    processing_time_ms: float


class ModelService:
    def __init__(self, model, meta: dict) -> None:
        self.model = model
        self.meta = meta
        self.version: str = meta["model_version"]
        self.threshold: float = float(meta["threshold"])
        self.threshold_high: float = float(meta["threshold_high"])

    @classmethod
    def load(cls, model_dir: Path) -> "ModelService":
        meta_path, model_path = model_dir / "model_meta.json", model_dir / "model.joblib"
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            model = joblib.load(model_path)
        except Exception as exc:  # noqa: BLE001 - reported through readiness, not raised to clients
            raise ModelLoadError(f"cannot load artifacts from {model_dir.name}: {type(exc).__name__}") from exc

        # Training/inference compatibility (spec §5.2): refuse to serve a mismatch.
        if meta.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
            raise ModelLoadError(
                f"feature schema mismatch: artifact {meta.get('feature_schema_version')} vs code {FEATURE_SCHEMA_VERSION}"
            )
        if meta.get("feature_names") != list(FEATURE_NAMES):
            raise ModelLoadError("feature names/order differ between artifact and code")
        if getattr(model, "n_features_in_", None) != len(FEATURE_NAMES):
            raise ModelLoadError("model input width differs from feature schema")
        if meta.get("classes") != ["normal", "anomalous"]:
            raise ModelLoadError("unexpected class mapping")
        if not 0 < float(meta["threshold"]) <= float(meta["threshold_high"]) < 1:
            raise ModelLoadError("invalid thresholds")
        return cls(model, meta)

    def risk_level(self, score: float) -> str:
        if score >= self.threshold_high:
            return "high"
        if score >= self.threshold:
            return "medium"
        return "low"

    def predict(self, path: str, query: str) -> Prediction:
        start = time.perf_counter()
        features = extract_features(path, query)
        vector = np.array([[features[name] for name in FEATURE_NAMES]], dtype=float)
        score = float(self.model.predict_proba(vector)[0, 1])
        label = "anomalous" if score >= self.threshold else "normal"
        confidence = score if label == "anomalous" else 1.0 - score
        tag = attack_tag(path, query, label)
        return Prediction(
            label=label,
            anomaly_score=round(score, 6),
            confidence=round(confidence, 6),
            threshold=self.threshold,
            risk_level=self.risk_level(score),
            attack_tag=tag,
            features=features,
            model_version=self.version,
            processing_time_ms=round((time.perf_counter() - start) * 1000, 3),
        )

    def public_info(self) -> dict:
        m = self.meta
        metrics = m.get("metrics", {})
        return {
            "model_version": m["model_version"],
            "model_type": m.get("model_type"),
            "dataset": m.get("dataset"),
            "feature_schema_version": m["feature_schema_version"],
            "feature_names": m["feature_names"],
            "classes": m["classes"],
            "threshold": m["threshold"],
            "threshold_high": m["threshold_high"],
            "threshold_policy": m.get("threshold_policy"),
            "risk_policy": m.get("risk_policy"),
            "selection_reason": m.get("selection_reason"),
            "metrics": {
                "test": metrics.get("test"),
                "test_at_threshold_high": metrics.get("test_at_threshold_high"),
                "test_unique_requests": metrics.get("test_unique_requests"),
                "test_recall_by_family": metrics.get("test_recall_by_family"),
                "test_no_pattern_anomalies": metrics.get("test_no_pattern_anomalies"),
                "minishop_controlled": metrics.get("minishop_controlled"),
                "latency": metrics.get("latency"),
            },
            "permutation_importance": m.get("permutation_importance"),
            "data": {k: m.get("data", {}).get(k) for k in ("rows_raw", "unique_requests", "split", "split_method")},
            "trained_at": m.get("trained_at"),
        }
