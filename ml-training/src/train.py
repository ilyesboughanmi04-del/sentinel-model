"""Reproducible training and evaluation for the Sentinel detector.

    python ml-training/src/train.py            # from the repo root

Pipeline
1. Load CSIC 2010 and build the parameters string (query for GET, body for POST/PUT).
2. Group-aware, stratified 60/20/20 split on unique (path, params) requests.
   Duplicates are kept (real repeated traffic) but never cross splits.
3. Feature schema f1 (sentinel_features): attack-evidence features only.
4. Evidence-isolation augmentation of the TRAINING split only (see below).
5. Compare models on validation; choose thresholds on validation.
6. Report final metrics once on the held-out test split, then on the MiniShop
   controlled set (a domain-transfer check, not an unbiased estimate: it was
   used while designing the features).
7. Refit the selected model on train+validation and export artifacts.

Evidence-isolation augmentation
In CSIC, rarer signals (path traversal, CRLF, overflow-length values) almost
always co-occur with stronger ones, so tree models never learn them on their
own. For every unique anomalous training request we add copies that keep a
single evidence feature, only for features that never fire on a normal training
request. This encodes the assumption "each attack signature is sufficient
evidence on its own", uses no data outside the training split, and leaves
validation and test untouched.
"""

from __future__ import annotations

import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
from sklearn.base import clone
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    fbeta_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from load_csic import load_csic  # noqa: E402
from sentinel_features import (  # noqa: E402
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    feature_vector,
    params_for,
    suspected_family,
)
from sentinel_features.normalize import decode_component  # noqa: E402

SEED = 42
SELECTED = "hgb_monotonic"
MODEL_VERSION = "sentinel-hgb-1.0.0"
REPORTS = REPO / "ml-training" / "reports"
ARTIFACTS = REPO / "backend" / "artifacts"
CONTROLLED = REPO / "ml-training" / "data" / "minishop_controlled.csv"

# Threshold policy (validation split only):
#   t      = threshold maximising F2 (recall weighted twice as much as precision) among
#            thresholds whose false-positive rate is <= MAX_FPR. Without the cap, F2 can
#            prefer "flag everything" whenever anomalies are common in the evaluation data,
#            while live traffic is mostly normal.
#   t_high = lowest threshold >= t whose validation precision is >= 0.98
F_BETA = 2.0
MAX_FPR = 0.02
HIGH_PRECISION = 0.98


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------
def build_dataset() -> tuple[pd.DataFrame, dict]:
    raw = load_csic()
    raw["params"] = [params_for(m, q, b) for m, q, b in zip(raw["method"], raw["query"], raw["body"])]

    info = {
        "rows_raw": int(len(raw)),
        "rows_by_label_raw": raw["label"].value_counts().to_dict(),
        "rows_by_method_label_raw": {
            f"{k[0]}/{k[1]}": int(v) for k, v in raw.groupby(["label", "method"]).size().items()
        },
        "missing_values": {c: int(v) for c, v in raw.isna().sum().items() if v},
    }

    # The model only sees (path, params), so request identity is defined on that pair.
    key = raw["path"] + "\x00" + raw["params"]
    conflicts = raw.assign(k=key).groupby("k")["label"].nunique()
    conflict_keys = set(conflicts[conflicts > 1].index)
    info["duplicate_rows"] = int(key.duplicated().sum())
    info["unique_requests"] = int(key.nunique())
    info["conflicting_keys_dropped"] = len(conflict_keys)

    df = raw.assign(k=key)
    df = df[~df["k"].isin(conflict_keys)].reset_index(drop=True)
    info["rows_used"] = int(len(df))
    info["rows_by_label_used"] = df["label"].value_counts().to_dict()

    df["family"] = [suspected_family(p, q) or "none" for p, q in zip(df["path"], df["params"])]
    return df, info


def group_split(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """60/20/20 split of unique requests, stratified by label; rows follow their request."""
    keys = df.drop_duplicates("k")[["k", "y"]]
    k_train, k_rest = train_test_split(keys, test_size=0.4, stratify=keys["y"], random_state=SEED)
    k_val, k_test = train_test_split(k_rest, test_size=0.5, stratify=k_rest["y"], random_state=SEED)
    return tuple(df[df["k"].isin(set(k["k"]))].reset_index(drop=True) for k in (k_train, k_val, k_test))


def featurize(paths, params) -> np.ndarray:
    return np.array([feature_vector(p, q) for p, q in zip(paths, params)], dtype=float)


def augment_isolated_evidence(X: np.ndarray, y: np.ndarray, keys) -> tuple[np.ndarray, np.ndarray, dict]:
    """Adds single-evidence copies of anomalous requests (training data only)."""
    unique = ~pd.Series(keys).duplicated().to_numpy()
    Xu, yu = X[unique], y[unique]
    fires = Xu > 0
    eligible = [j for j in range(X.shape[1]) if fires[yu == 1, j].any() and not fires[yu == 0, j].any()]

    rows = []
    for x in Xu[yu == 1]:
        if (x > 0).sum() < 2:
            continue  # already a single-evidence example
        for j in eligible:
            if x[j] > 0:
                r = np.zeros_like(x)
                r[j] = x[j]
                rows.append(r)
    extra = np.array(rows).reshape(-1, X.shape[1])
    info = {"eligible_features": [FEATURE_NAMES[j] for j in eligible], "rows_added": len(extra)}
    return np.vstack([X, extra]), np.concatenate([y, np.ones(len(extra), dtype=int)]), info


def text_view(paths, params) -> list[str]:
    """Decoded text for the TF-IDF comparison model."""
    return [
        decode_component(p, plus_as_space=False)[0].lower() + " " + decode_component(q, plus_as_space=True)[0].lower()
        for p, q in zip(paths, params)
    ]


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
def candidate_models() -> dict[str, Pipeline]:
    monotonic = [1] * len(FEATURE_NAMES)  # more attack evidence never lowers the score
    return {
        "logistic_regression": Pipeline(
            [
                ("scale", StandardScaler()),
                ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", random_state=SEED)),
            ]
        ),
        "decision_tree": Pipeline(
            [("clf", DecisionTreeClassifier(max_depth=10, min_samples_leaf=5, class_weight="balanced", random_state=SEED))]
        ),
        "random_forest": Pipeline(
            [
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=300, min_samples_leaf=2, class_weight="balanced", n_jobs=-1, random_state=SEED
                    ),
                )
            ]
        ),
        "hgb": Pipeline(
            [
                (
                    "clf",
                    HistGradientBoostingClassifier(
                        max_iter=300, learning_rate=0.08, class_weight="balanced", random_state=SEED
                    ),
                )
            ]
        ),
        "hgb_monotonic": Pipeline(
            [
                (
                    "clf",
                    HistGradientBoostingClassifier(
                        max_iter=300,
                        learning_rate=0.08,
                        monotonic_cst=monotonic,
                        class_weight="balanced",
                        random_state=SEED,
                    ),
                )
            ]
        ),
    }


def tfidf_model() -> Pipeline:
    return Pipeline(
        [
            ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(1, 3), min_df=3, max_features=50000, sublinear_tf=True)),
            ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", random_state=SEED)),
        ]
    )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def metrics_at(y, score, t) -> dict:
    pred = (np.asarray(score) >= t).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "threshold": round(float(t), 4),
        "accuracy": round(float(accuracy_score(y, pred)), 4),
        "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
        "f2": round(float(fbeta_score(y, pred, beta=F_BETA, zero_division=0)), 4),
        "false_positive_rate": round(float(fp / (fp + tn)), 4) if (fp + tn) else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def ranking_metrics(y, score) -> dict:
    return {
        "roc_auc": round(float(roc_auc_score(y, score)), 4),
        "pr_auc": round(float(average_precision_score(y, score)), 4),
    }


def choose_thresholds(y, score) -> tuple[float, float]:
    y, score = np.asarray(y), np.asarray(score)
    precision, recall, thresholds = precision_recall_curve(y, score)
    precision, recall = precision[:-1], recall[:-1]
    b2 = F_BETA**2
    fbeta = (1 + b2) * precision * recall / np.maximum(b2 * precision + recall, 1e-12)
    negatives = np.sort(score[y == 0])
    fpr = 1.0 - np.searchsorted(negatives, thresholds, side="left") / len(negatives)
    fbeta = np.where(fpr <= MAX_FPR, fbeta, -1.0)
    t = float(thresholds[int(np.argmax(fbeta))]) if (fbeta >= 0).any() else float(thresholds.max())
    ok = (thresholds >= t) & (precision >= HIGH_PRECISION)
    t_high = float(thresholds[ok].min()) if ok.any() else max(t, 0.9)
    return t, max(t_high, t)


def risk_level(score: float, t: float, t_high: float) -> str:
    return "high" if score >= t_high else "medium" if score >= t else "low"


def summary_row(name, features, y_val, val_score, y_ctrl, ctrl_score, extra=None) -> dict:
    t, _ = choose_thresholds(y_val, val_score)
    val = metrics_at(y_val, val_score, t)
    ctrl = metrics_at(y_ctrl, ctrl_score, t)
    return {
        "model": name,
        "features": features,
        **ranking_metrics(y_val, val_score),
        **{k: v for k, v in val.items() if k != "confusion_matrix"},
        "minishop_recall": ctrl["recall"],
        "minishop_fpr": ctrl["false_positive_rate"],
        **(extra or {}),
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    ARTIFACTS.mkdir(parents=True, exist_ok=True)

    df, data_info = build_dataset()
    print("dataset:", json.dumps(data_info, indent=2))

    train_df, val_df, test_df = group_split(df)
    assert not set(train_df["k"]) & set(test_df["k"]) and not set(val_df["k"]) & set(test_df["k"])
    assert not set(train_df["k"]) & set(val_df["k"])
    split_info = {
        name: {"rows": len(d), "unique_requests": int(d["k"].nunique()), "anomalous_rows": int(d["y"].sum())}
        for name, d in [("train", train_df), ("validation", val_df), ("test", test_df)]
    }
    print("split:", split_info)

    X_train, X_val, X_test = (featurize(d["path"], d["params"]) for d in (train_df, val_df, test_df))
    y_train, y_val, y_test = (d["y"].to_numpy() for d in (train_df, val_df, test_df))
    X_train_aug, y_train_aug, aug_info = augment_isolated_evidence(X_train, y_train, train_df["k"])
    print("augmentation:", aug_info)

    controlled = pd.read_csv(CONTROLLED, keep_default_na=False)
    X_ctrl = featurize(controlled["path"], controlled["query"])  # live: query only, bodies never sent
    y_ctrl = (controlled["label"] == "anomalous").astype(int).to_numpy()

    # --- model comparison (validation) --------------------------------------
    comparison, fitted = [], {}
    for name, model in candidate_models().items():
        start = time.perf_counter()
        model.fit(X_train_aug, y_train_aug)
        seconds = round(time.perf_counter() - start, 2)
        fitted[name] = model
        comparison.append(
            summary_row(name, f"{FEATURE_SCHEMA_VERSION} + augmentation", y_val, model.predict_proba(X_val)[:, 1],
                        y_ctrl, model.predict_proba(X_ctrl)[:, 1], {"train_seconds": seconds})
        )
    # Ablation: the selected model without augmentation.
    ablation = clone(candidate_models()[SELECTED]).fit(X_train, y_train)
    comparison.append(
        summary_row(f"{SELECTED} (no augmentation)", FEATURE_SCHEMA_VERSION, y_val, ablation.predict_proba(X_val)[:, 1],
                    y_ctrl, ablation.predict_proba(X_ctrl)[:, 1])
    )
    # Comparison only: character n-grams learn one application's vocabulary.
    tf = tfidf_model().fit(text_view(train_df["path"], train_df["params"]), y_train)
    comparison.append(
        summary_row("tfidf_char_ngram_lr", "char 1-3 grams (comparison only)",
                    y_val, tf.predict_proba(text_view(val_df["path"], val_df["params"]))[:, 1],
                    y_ctrl, tf.predict_proba(text_view(controlled["path"], controlled["query"]))[:, 1])
    )
    comparison_df = pd.DataFrame(comparison)
    comparison_df.to_csv(REPORTS / "model_comparison.csv", index=False)
    print(comparison_df.to_string(index=False))

    # --- selected model: thresholds from validation, metrics from test ------
    model = fitted[SELECTED]
    t, t_high = choose_thresholds(y_val, model.predict_proba(X_val)[:, 1])

    test_score = model.predict_proba(X_test)[:, 1]
    test_metrics = {**ranking_metrics(y_test, test_score), **metrics_at(y_test, test_score, t)}
    test_high = metrics_at(y_test, test_score, t_high)
    uniq = test_df.assign(score=test_score).drop_duplicates("k")
    test_unique = {
        **ranking_metrics(uniq["y"], uniq["score"]),
        **metrics_at(uniq["y"].to_numpy(), uniq["score"].to_numpy(), t),
    }

    # Recall per heuristic family, on unique anomalous test requests.
    fam = uniq.assign(pred=(uniq["score"] >= t).astype(int))
    anom = fam[fam["y"] == 1]
    recall_by_family = [
        {"family": f, "count": int(len(g)), "recall": round(float(g["pred"].mean()), 4)}
        for f, g in anom.groupby("family")
    ]
    no_pattern = anom[anom["family"] == "none"]
    no_pattern_split = {
        "no_params (resource probes)": {
            "count": int((no_pattern["params"] == "").sum()),
            "recall": round(float(no_pattern.loc[no_pattern["params"] == "", "pred"].mean()), 4),
        },
        "with_params (app-specific tampering)": {
            "count": int((no_pattern["params"] != "").sum()),
            "recall": round(float(no_pattern.loc[no_pattern["params"] != "", "pred"].mean()), 4),
        },
    }

    ctrl_score = model.predict_proba(X_ctrl)[:, 1]
    ctrl_metrics = metrics_at(y_ctrl, ctrl_score, t)
    controlled_out = controlled.assign(
        anomaly_score=ctrl_score.round(4),
        predicted=np.where(ctrl_score >= t, "anomalous", "normal"),
        risk_level=[risk_level(s, t, t_high) for s in ctrl_score],
        attack_tag=[suspected_family(p, q) for p, q in zip(controlled["path"], controlled["query"])],
    )
    controlled_out["correct"] = controlled_out["predicted"] == controlled_out["label"]
    controlled_out.to_csv(REPORTS / "minishop_controlled_results.csv", index=False)

    # Permutation importance on unique validation requests (model-agnostic).
    vu = val_df.drop_duplicates("k")
    perm = permutation_importance(
        model, featurize(vu["path"], vu["params"]), vu["y"].to_numpy(),
        scoring="average_precision", n_repeats=5, random_state=SEED,
    )
    importance = sorted(
        ({"feature": f, "importance": round(float(m), 4), "std": round(float(s), 4)}
         for f, m, s in zip(FEATURE_NAMES, perm.importances_mean, perm.importances_std)),
        key=lambda r: -r["importance"],
    )

    # --- final model: refit on train + validation ---------------------------
    trval = pd.concat([train_df, val_df], ignore_index=True)
    X_trval_aug, y_trval_aug, final_aug = augment_isolated_evidence(
        np.vstack([X_train, X_val]), np.concatenate([y_train, y_val]), trval["k"]
    )
    final = clone(model).fit(X_trval_aug, y_trval_aug)

    # Latency of the exported model: one request, feature extraction + inference.
    sample = test_df.drop_duplicates("k").sample(500, random_state=SEED)
    final.predict_proba(featurize(sample["path"][:5], sample["params"][:5]))
    times = []
    for p, q in zip(sample["path"], sample["params"]):
        start = time.perf_counter()
        final.predict_proba(np.array([feature_vector(p, q)]))
        times.append((time.perf_counter() - start) * 1000)
    latency = {
        "n": len(times),
        "p50_ms": round(float(np.percentile(times, 50)), 3),
        "p95_ms": round(float(np.percentile(times, 95)), 3),
        "mean_ms": round(float(np.mean(times)), 3),
        "conditions": f"single request, local {platform.machine()} CPU, Python {platform.python_version()}, "
                      f"scikit-learn {sklearn.__version__}",
    }

    # --- plots ----------------------------------------------------------------
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))
    precision, recall, _ = precision_recall_curve(y_test, test_score)
    axes[0].plot(recall, precision)
    axes[0].scatter([test_metrics["recall"]], [test_metrics["precision"]], label=f"t = {t:.3f}", zorder=3)
    axes[0].scatter([test_high["recall"]], [test_high["precision"]], label=f"t_high = {t_high:.3f}", zorder=3)
    axes[0].set(xlabel="Recall", ylabel="Precision", title="Precision-recall (CSIC test)", xlim=(0, 1.01), ylim=(0, 1.01))
    axes[0].legend()
    cmd = test_metrics["confusion_matrix"]
    cm = np.array([[cmd["tn"], cmd["fp"]], [cmd["fn"], cmd["tp"]]])
    axes[1].imshow(cm, cmap="Greens")
    for (i, j), v in np.ndenumerate(cm):
        axes[1].text(j, i, f"{v:,}", ha="center", va="center", fontsize=13,
                     color="white" if v > cm.max() / 2 else "black")
    axes[1].set(xticks=[0, 1], yticks=[0, 1], xticklabels=["normal", "anomalous"],
                yticklabels=["normal", "anomalous"], xlabel="Predicted", ylabel="Actual",
                title=f"Confusion matrix (CSIC test, t = {t:.3f})")
    fig.tight_layout()
    fig.savefig(REPORTS / "test_evaluation.png", dpi=130)
    plt.close(fig)

    # --- export ---------------------------------------------------------------
    meta = {
        "model_version": MODEL_VERSION,
        "model_type": "HistGradientBoostingClassifier, monotonic increasing in every feature (scikit-learn Pipeline)",
        "candidates": comparison_df["model"].tolist(),
        "selection_reason": (
            "CSIC validation PR-AUC is practically tied across tree models; the monotonic model guarantees that "
            "more attack evidence never lowers the score, and with augmentation it transfers to MiniShop traffic."
        ),
        "dataset": "CSIC 2010 HTTP Dataset (normalTrafficTraining, normalTrafficTest, anomalousTrafficTest)",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "classes": ["normal", "anomalous"],
        "positive_class": "anomalous",
        "threshold": round(t, 4),
        "threshold_high": round(t_high, 4),
        "threshold_policy": (
            f"threshold maximises F{F_BETA:g} on validation subject to false-positive rate <= {MAX_FPR}; threshold_high is the lowest threshold >= threshold "
            f"with validation precision >= {HIGH_PRECISION}"
        ),
        "risk_policy": {
            "low": "score < threshold (predicted normal)",
            "medium": "threshold <= score < threshold_high",
            "high": "score >= threshold_high",
        },
        "metrics": {
            "test": test_metrics,
            "test_at_threshold_high": test_high,
            "test_unique_requests": test_unique,
            "test_recall_by_family": recall_by_family,
            "test_no_pattern_anomalies": no_pattern_split,
            "minishop_controlled": ctrl_metrics,
            "latency": latency,
        },
        "permutation_importance": importance,
        "data": {
            **data_info,
            "split": split_info,
            "split_method": "group-aware stratified 60/20/20 on unique (path, params); duplicates stay in their split",
            "augmentation": {"training_split": aug_info, "final_refit": final_aug},
            "seed": SEED,
        },
        "training": {
            "params": {k: v for k, v in final.named_steps["clf"].get_params().items()},
            "final_fit": "train + validation, thresholds and metrics unchanged",
            "python": platform.python_version(),
            "scikit_learn": sklearn.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
        },
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    joblib.dump(final, ARTIFACTS / "model.joblib", compress=3)
    (ARTIFACTS / "model_meta.json").write_text(json.dumps(meta, indent=2, default=str), encoding="utf-8")
    (REPORTS / "metrics.json").write_text(json.dumps(meta["metrics"], indent=2), encoding="utf-8")

    print(f"\nthresholds: t={t:.4f} t_high={t_high:.4f}")
    print("test:", json.dumps(test_metrics))
    print("test @t_high:", json.dumps(test_high))
    print("test unique:", json.dumps(test_unique))
    print("recall by family:", recall_by_family)
    print("no-pattern anomalies:", no_pattern_split)
    print("minishop controlled:", json.dumps(ctrl_metrics))
    errors = controlled_out[~controlled_out["correct"]]
    print(errors[["label", "path", "query", "anomaly_score", "risk_level", "note"]].to_string())
    print("latency:", latency)
    print("importance:", importance[:8])


if __name__ == "__main__":
    main()
