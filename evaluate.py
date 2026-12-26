"""Measure the trained model on labelled CIC-IDS2017 traffic.

Every CSV except Monday's (the training day) is scored. Only the model is
measured: the dashboard's batch-level rules are not applied.

Tuesday and Wednesday were used to choose the model. Thursday and Friday
were not, so their results show how it does on unseen attacks.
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
    result = pd.concat(parts).groupby("label")["flagged"].agg(flows="size", flagged="sum").reset_index()
    result["split"] = "validation" if path.name.startswith(("Tuesday", "Wednesday")) else "test"
    return result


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
    for split, rows in counts.groupby("split"):
        report(split, rows)


def report(split, counts):
    by_label = counts.groupby("label")[["flows", "flagged"]].sum()
    by_label["flagged_%"] = (100 * by_label["flagged"] / by_label["flows"]).round(2)
    print(f"\n{split.upper()}: flows flagged as anomalous, by true label")
    print(by_label.sort_values("flows", ascending=False).to_string())

    benign = counts["label"] == "BENIGN"
    tp, attacks = counts.loc[~benign, "flagged"].sum(), counts.loc[~benign, "flows"].sum()
    fp, normal = counts.loc[benign, "flagged"].sum(), counts.loc[benign, "flows"].sum()
    print(f"Precision: {tp / (tp + fp) if tp + fp else 0:.3f}")
    print(f"Recall: {tp / attacks if attacks else 0:.3f}")
    print(f"False positive rate: {fp / normal if normal else 0:.3f}")


if __name__ == "__main__":
    main()
