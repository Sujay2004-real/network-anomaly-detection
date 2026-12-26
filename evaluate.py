"""Measure the trained Isolation Forest on labelled CIC-IDS2017 traffic.

Every CSV except Monday's (the training day) is scored. Only the model is
measured: the dashboard's batch-level flood rules are not applied.
"""
import argparse
import os
from pathlib import Path

import pandas as pd
from joblib import Parallel, delayed

from config import DATASET_DIR, MODEL_DIR
from models.detector import FEATURE_COLS, AnomalyDetector


def score_file(path, model_dir):
    """Return flow and flagged counts per label for one CSV."""
    wanted = set(FEATURE_COLS) | {"Label"}
    detector = AnomalyDetector()
    detector.load(model_dir)
    detector.model.n_jobs = 1  # files are already scored in parallel
    parts = []
    # Chunks keep memory use low. latin-1: the web attack labels contain
    # bytes that are not valid UTF-8.
    for df in pd.read_csv(path, encoding="latin-1", chunksize=100_000, usecols=lambda c: c.strip() in wanted):
        df.columns = [c.strip() for c in df.columns]
        df = df.dropna(subset=["Label"])
        if df.empty:
            continue
        predictions, _ = detector.predict(df)
        parts.append(pd.DataFrame({"label": df["Label"].str.strip().str.replace(r"[^\x00-\x7f]+", "-", regex=True).to_numpy(), "flagged": predictions == -1}))
    return pd.concat(parts).groupby("label")["flagged"].agg(flows="size", flagged="sum").reset_index()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", default=DATASET_DIR)
    parser.add_argument("--model-dir", default=str(MODEL_DIR))
    parser.add_argument("--jobs", type=int, default=min(3, os.cpu_count() or 1))
    args = parser.parse_args()

    files = [p for p in sorted(Path(args.dataset_dir).glob("*.csv")) if not p.name.startswith("Monday")]
    if not files:
        parser.error(f"No test CSV files found in {args.dataset_dir}")

    counts = pd.concat(Parallel(n_jobs=args.jobs)(delayed(score_file)(p, args.model_dir) for p in files))
    by_label = counts.groupby("label")[["flows", "flagged"]].sum()
    by_label["flagged_%"] = (100 * by_label["flagged"] / by_label["flows"]).round(2)
    print("\nFlows flagged as anomalous, by true label")
    print(by_label.sort_values("flows", ascending=False).to_string())

    benign = counts["label"] == "BENIGN"
    tp, attacks = counts.loc[~benign, "flagged"].sum(), counts.loc[~benign, "flows"].sum()
    fp, normal = counts.loc[benign, "flagged"].sum(), counts.loc[benign, "flows"].sum()
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / attacks if attacks else 0
    print(f"\nPrecision: {precision:.3f}")
    print(f"Recall: {recall:.3f}")
    print(f"False positive rate: {fp / normal if normal else 0:.3f}")


if __name__ == "__main__":
    main()
