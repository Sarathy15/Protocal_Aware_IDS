"""Quantitative model evaluation metrics (classification + ROC/PR curves)."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


def evaluate_binary_classifier(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Compute genuine classification metrics from true labels and predicted probabilities."""
    y_true = np.asarray(y_true, dtype=int)
    y_prob = np.asarray(y_prob, dtype=np.float64)
    y_pred = (y_prob >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    auc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) > 1 else None

    # Downsample ROC curve points for lightweight JSON transport to dashboard
    roc_points: list[dict[str, float]] = []
    if auc is not None:
        fpr, tpr, _ = roc_curve(y_true, y_prob)
        step = max(1, len(fpr) // 50)
        for i in range(0, len(fpr), step):
            roc_points.append({"fpr": round(float(fpr[i]), 5), "tpr": round(float(tpr[i]), 5)})
        if roc_points[-1]["fpr"] < 1.0:
            roc_points.append({"fpr": 1.0, "tpr": 1.0})

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "roc_auc": round(auc, 6) if auc is not None else None,
        "threshold": float(threshold),
        "support": int(len(y_true)),
        "positive_rate": round(float(y_true.mean()), 6),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "roc_curve": roc_points,
    }

