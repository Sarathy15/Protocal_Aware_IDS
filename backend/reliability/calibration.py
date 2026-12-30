"""Probability calibration evaluation (Brier Score, ECE, reliability diagram)."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import brier_score_loss


def compute_calibration_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    n_bins: int = 10,
) -> dict[str, Any]:
    """Compute genuine Brier Score, Expected Calibration Error (ECE), and reliability bins."""
    y_true = np.asarray(y_true, dtype=np.float64)
    y_prob = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    n = len(y_true)
    if n == 0:
        raise ValueError("Cannot compute calibration metrics on an empty array.")

    brier = float(brier_score_loss(y_true, y_prob))
    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    bins: list[dict[str, Any]] = []
    ece = 0.0
    mce = 0.0

    for i in range(n_bins):
        low = bin_edges[i]
        high = bin_edges[i + 1]
        if i == n_bins - 1:
            mask = (y_prob >= low) & (y_prob <= high)
        else:
            mask = (y_prob >= low) & (y_prob < high)
        count = int(mask.sum())
        if count == 0:
            continue
        mean_pred = float(np.mean(y_prob[mask]))
        mean_true = float(np.mean(y_true[mask]))
        gap = abs(mean_pred - mean_true)
        ece += (count / n) * gap
        mce = max(mce, gap)
        bins.append(
            {
                "bin": f"{low:.1f}-{high:.1f}",
                "bin_center": round(float((low + high) / 2.0), 3),
                "count": count,
                "mean_predicted_prob": round(mean_pred, 6),
                "observed_frequency": round(mean_true, 6),
                "calibration_gap": round(gap, 6),
            }
        )

    return {
        "brier_score": round(brier, 6),
        "expected_calibration_error": round(float(ece), 6),
        "max_calibration_error": round(float(mce), 6),
        "n_bins": n_bins,
        "sample_count": n,
        "reliability_diagram": bins,
        "note": (
            "Raw XGBoost probabilities should NOT be interpreted as calibrated confidence "
            "unless ECE and Brier Score are sufficiently low on a held-out evaluation set."
        ),
    }

