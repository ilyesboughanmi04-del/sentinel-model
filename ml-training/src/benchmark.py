"""Evaluation-protocol comparison on CSIC 2010 (report material, not used by the API).

    python ml-training/src/benchmark.py        # from the repo root

Shows how much of the gap between published CSIC 2010 results and Sentinel's
numbers comes from the evaluation protocol and the feature choice rather than
model quality. Two models x two protocols:

  models     tfidf_char_ngram_lr  CSIC-vocabulary model (character 1-3 grams)
             hgb_monotonic_f1     Sentinel's deployed design (evidence-only f1 + augmentation)
  protocols  random_row_split     common in the literature: rows split at random, so identical
                                  requests (79% of rows are duplicates) land in train AND test
             group_split          Sentinel's protocol: identical requests never cross splits

Each cell trains on the training split and evaluates on the test split.
Thresholds are chosen on a validation split with the same rule as train.py (max F2).
MiniShop columns show the same fitted model on the controlled MiniShop set.
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.model_selection import train_test_split

sys.path.insert(0, str(Path(__file__).resolve().parent))
from train import (  # noqa: E402
    CONTROLLED,
    REPORTS,
    SEED,
    SELECTED,
    augment_isolated_evidence,
    build_dataset,
    candidate_models,
    choose_thresholds,
    featurize,
    group_split,
    metrics_at,
    ranking_metrics,
    text_view,
    tfidf_model,
)


def random_row_split(df: pd.DataFrame):
    train, rest = train_test_split(df, test_size=0.4, stratify=df["y"], random_state=SEED)
    val, test = train_test_split(rest, test_size=0.5, stratify=rest["y"], random_state=SEED)
    return train.reset_index(drop=True), val.reset_index(drop=True), test.reset_index(drop=True)


def main() -> None:
    df, _ = build_dataset()
    controlled = pd.read_csv(CONTROLLED, keep_default_na=False)
    y_ctrl = (controlled["label"] == "anomalous").astype(int).to_numpy()

    rows = []
    for protocol, splitter in [("random_row_split", random_row_split), ("group_split", group_split)]:
        tr, va, te = splitter(df)
        leaked = te["k"].isin(set(tr["k"])).mean()
        ytr, yva, yte = (d["y"].to_numpy() for d in (tr, va, te))

        # CSIC-vocabulary model.
        tf = tfidf_model().fit(text_view(tr["path"], tr["params"]), ytr)
        scores = {
            "tfidf_char_ngram_lr": (
                tf.predict_proba(text_view(va["path"], va["params"]))[:, 1],
                tf.predict_proba(text_view(te["path"], te["params"]))[:, 1],
                tf.predict_proba(text_view(controlled["path"], controlled["query"]))[:, 1],
            )
        }

        # Sentinel's design.
        Xtr = featurize(tr["path"], tr["params"])
        Xa, ya, _ = augment_isolated_evidence(Xtr, ytr, tr["k"])
        hgb = clone(candidate_models()[SELECTED]).fit(Xa, ya)
        scores["hgb_monotonic_f1"] = (
            hgb.predict_proba(featurize(va["path"], va["params"]))[:, 1],
            hgb.predict_proba(featurize(te["path"], te["params"]))[:, 1],
            hgb.predict_proba(featurize(controlled["path"], controlled["query"]))[:, 1],
        )

        for model, (s_val, s_test, s_ctrl) in scores.items():
            t, _ = choose_thresholds(yva, s_val)
            m = metrics_at(yte, s_test, t)
            c = metrics_at(y_ctrl, s_ctrl, t)
            rows.append(
                {
                    "protocol": protocol,
                    "model": model,
                    "test_rows_seen_in_train": round(float(leaked), 4),
                    **ranking_metrics(yte, s_test),
                    "accuracy": m["accuracy"],
                    "precision": m["precision"],
                    "recall": m["recall"],
                    "f1": m["f1"],
                    "fpr": m["false_positive_rate"],
                    "minishop_recall": c["recall"],
                    "minishop_fpr": c["false_positive_rate"],
                }
            )
            print(rows[-1])

    out = pd.DataFrame(rows)
    out.to_csv(REPORTS / "benchmark_comparison.csv", index=False)
    print("\n" + out.to_string(index=False))


if __name__ == "__main__":
    np.random.seed(SEED)
    main()
