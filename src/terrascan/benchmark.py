"""Reproducible ML evaluation on user-supplied, labelled exposure datasets.

Expected CSV columns: kev, epss, criticality, relationship_exposure,
evidence_confidence, exploited (0/1). Never use synthetic labels as proof.
"""
from __future__ import annotations
from pathlib import Path
import json
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, classification_report,
                             confusion_matrix, roc_auc_score, precision_recall_curve)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

FEATURES = ["kev", "epss", "criticality", "relationship_exposure", "evidence_confidence"]
TARGET = "exploited"

def run_benchmark(csv_path: str, output_dir: str = "artifacts/benchmark", seed: int = 42) -> dict:
    frame = pd.read_csv(csv_path)
    missing = sorted(set(FEATURES + [TARGET]) - set(frame.columns))
    if missing:
        raise ValueError(f"Dataset missing required columns: {missing}")
    if len(frame) < 40:
        raise ValueError("At least 40 labelled rows are required for this exploratory split")
    y = frame[TARGET].astype(int)
    if y.nunique() != 2 or y.value_counts().min() < 5:
        raise ValueError("Both target classes need at least five labelled examples")
    X = frame[FEATURES].copy()
    X["kev"] = X["kev"].astype(int)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=seed, stratify=y)
    pipeline = Pipeline([("impute", SimpleImputer(strategy="median")),
                         ("scale", StandardScaler()),
                         ("model", LogisticRegression(class_weight="balanced", max_iter=2000,
                                                       random_state=seed))])
    pipeline.fit(X_train, y_train)
    probabilities = pipeline.predict_proba(X_test)[:, 1]
    predictions = (probabilities >= 0.5).astype(int)
    metrics = {"rows": int(len(frame)), "train_rows": int(len(X_train)),
               "test_rows": int(len(X_test)), "positive_rate": float(y.mean()),
               "roc_auc": float(roc_auc_score(y_test, probabilities)),
               "average_precision": float(average_precision_score(y_test, probabilities)),
               "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
               "classification_report": classification_report(y_test, predictions,
                    output_dict=True, zero_division=0),
               "seed": seed,
               "caveat": "Exploratory only. A random split may leak time/entity information; use temporal and organisation-held-out validation before product claims."}
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    import joblib
    joblib.dump(pipeline, out / "baseline_model.joblib")
    return metrics
