"""SHAP TreeExplainer integration for XGBoost intrusion detection.

Provides:
- Local feature attribution (raw transformed + aggregated back to base features)
- Waterfall plot data (base value, positive/negative contributions, predicted value)
- Global feature importance computed over real background/sample records
"""

from __future__ import annotations

import logging
from typing import Any, Optional

import numpy as np
import shap

from backend.models.model_loader import ModelBundle
from backend.preprocessing.preprocessing import records_to_ordered_df

logger = logging.getLogger(__name__)


def _aggregate_to_base_features(
    transformed_names: list[str],
    values: np.ndarray,
    base_features: list[str],
    categorical_features: list[str],
) -> dict[str, float]:
    """Sum one-hot-encoded SHAP contributions back to their parent feature name."""
    aggregated: dict[str, float] = {f: 0.0 for f in base_features}
    cat_set = set(categorical_features)
    for name, val in zip(transformed_names, values):
        matched = None
        if name in aggregated:
            matched = name
        else:
            for cat in cat_set:
                if name.startswith(f"{cat}_"):
                    matched = cat
                    break
        if matched is not None:
            aggregated[matched] += float(val)
    return aggregated


class ShapExplainerService:
    """Computes genuine SHAP attributions using TreeExplainer on XGBoost."""

    def __init__(self, bundle: ModelBundle) -> None:
        self.bundle = bundle
        self._explainer: Optional[shap.TreeExplainer] = None

    def _get_explainer(self) -> shap.TreeExplainer:
        if self._explainer is None:
            self._explainer = shap.TreeExplainer(self.bundle.model)
        return self._explainer

    def _transform_records(self, records: list[dict[str, Any]]) -> np.ndarray:
        df = records_to_ordered_df(
            records,
            required_features=self.bundle.required_features,
            numeric_features=self.bundle.numeric_features,
            categorical_features=self.bundle.categorical_features,
        )
        return np.asarray(self.bundle.preprocessor.transform(df), dtype=np.float64)

    def explain_local(self, record: dict[str, Any], top_k: int = 12) -> dict[str, Any]:
        """Compute local SHAP explanation & waterfall structure for a single record."""
        X = self._transform_records([record])
        explainer = self._get_explainer()
        raw_shap = explainer.shap_values(X)
        if isinstance(raw_shap, list):
            shap_vec = np.asarray(raw_shap[-1][0], dtype=np.float64)
            base_val = float(np.asarray(explainer.expected_value).ravel()[-1])
        else:
            shap_arr = np.asarray(raw_shap, dtype=np.float64)
            shap_vec = shap_arr[0] if shap_arr.ndim == 2 else shap_arr[0, :, -1]
            ev = np.asarray(explainer.expected_value, dtype=np.float64).ravel()
            base_val = float(ev[-1])

        agg = _aggregate_to_base_features(
            self.bundle.transformed_feature_names,
            shap_vec,
            self.bundle.required_features,
            self.bundle.categorical_features,
        )

        # Sort by absolute contribution magnitude
        sorted_items = sorted(agg.items(), key=lambda kv: abs(kv[1]), reverse=True)
        contributions = []
        running = base_val
        for feat, val in sorted_items[:top_k]:
            start = running
            running += val
            contributions.append(
                {
                    "feature": feat,
                    "value": record.get(feat),
                    "shap_value": round(float(val), 6),
                    "abs_shap": round(float(abs(val)), 6),
                    "direction": "increases_attack_risk" if val >= 0 else "decreases_attack_risk",
                    "cumulative_start": round(float(start), 6),
                    "cumulative_end": round(float(running), 6),
                }
            )

        probs = self.bundle.model.predict_proba(X)[0]
        p_attack = float(probs[1])
        cls = 1 if p_attack >= self.bundle.decision_threshold else 0

        return {
            "method": "SHAP (TreeExplainer)",
            "space": "log_odds_margin",
            "base_value": round(base_val, 6),
            "total_shap_sum": round(float(sum(agg.values())), 6),
            "predicted_margin": round(float(base_val + sum(agg.values())), 6),
            "predicted_class": cls,
            "label": "Attack" if cls == 1 else "Normal",
            "attack_probability": round(p_attack, 6),
            "contributions": contributions,
            "all_attributions": {k: round(float(v), 6) for k, v in sorted_items},
            "feature_ranking": [k for k, _ in sorted_items],
        }

    def explain_global(self, records: list[dict[str, Any]], max_samples: int = 200) -> dict[str, Any]:
        """Compute mean |SHAP| global importance across real evaluation/background records."""
        if not records:
            raise ValueError("At least one record is required for global SHAP summary.")
        sample = records[:max_samples]
        X = self._transform_records(sample)
        explainer = self._get_explainer()
        raw_shap = explainer.shap_values(X)
        if isinstance(raw_shap, list):
            mat = np.asarray(raw_shap[-1], dtype=np.float64)
        else:
            arr = np.asarray(raw_shap, dtype=np.float64)
            mat = arr if arr.ndim == 2 else arr[:, :, -1]

        totals: dict[str, list[float]] = {f: [] for f in self.bundle.required_features}
        for row in mat:
            agg = _aggregate_to_base_features(
                self.bundle.transformed_feature_names,
                row,
                self.bundle.required_features,
                self.bundle.categorical_features,
            )
            for feat, val in agg.items():
                totals[feat].append(val)

        summary = []
        for feat, vals in totals.items():
            arr_v = np.asarray(vals, dtype=np.float64)
            summary.append(
                {
                    "feature": feat,
                    "mean_abs_shap": round(float(np.mean(np.abs(arr_v))), 6),
                    "mean_shap": round(float(np.mean(arr_v)), 6),
                    "max_abs_shap": round(float(np.max(np.abs(arr_v))), 6),
                }
            )
        summary.sort(key=lambda d: d["mean_abs_shap"], reverse=True)
        return {
            "method": "SHAP (TreeExplainer Global Summary)",
            "sample_count": len(sample),
            "features": summary,
        }

