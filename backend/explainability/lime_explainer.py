"""LIME tabular explainer operating in the exact model preprocessing space."""

from __future__ import annotations

import logging
from typing import Any, Optional

import numpy as np
from lime.lime_tabular import LimeTabularExplainer

from backend.models.model_loader import ModelBundle
from backend.preprocessing.preprocessing import records_to_ordered_df

logger = logging.getLogger(__name__)


def _map_lime_term_to_base(
    term: str,
    base_features: list[str],
    categorical_features: list[str],
) -> Optional[str]:
    """Extract the base feature name from a LIME rule string like 'sbytes <= 1.2' or 'proto_tcp > 0.5'."""
    for feat in sorted(base_features, key=len, reverse=True):
        if feat in term:
            return feat
    for cat in sorted(categorical_features, key=len, reverse=True):
        if f"{cat}_" in term:
            return cat
    return None


class LimeExplainerService:
    """Computes genuine local LIME explanations using saved training background statistics."""

    def __init__(
        self,
        bundle: ModelBundle,
        background_transformed: Optional[np.ndarray] = None,
        random_seed: int = 42,
    ) -> None:
        self.bundle = bundle
        self.random_seed = random_seed
        self._background = background_transformed
        self._explainer: Optional[LimeTabularExplainer] = None

    def set_background(self, background_transformed: np.ndarray) -> None:
        self._background = np.asarray(background_transformed, dtype=np.float64)
        self._explainer = None

    def _get_explainer(self) -> LimeTabularExplainer:
        if self._explainer is not None:
            return self._explainer
        if self._background is None or len(self._background) < 5:
            raise RuntimeError(
                "LIME background distribution not loaded. Ensure background_sample.npy exists in models_storage."
            )
        self._explainer = LimeTabularExplainer(
            training_data=self._background,
            feature_names=self.bundle.transformed_feature_names,
            class_names=["Normal", "Attack"],
            mode="classification",
            discretize_continuous=True,
            random_state=self.random_seed,
        )
        return self._explainer

    def explain_local(
        self,
        record: dict[str, Any],
        num_features: int = 12,
        num_samples: int = 500,
    ) -> dict[str, Any]:
        """Generate a reproducible local LIME explanation for a single record."""
        df = records_to_ordered_df(
            [record],
            required_features=self.bundle.required_features,
            numeric_features=self.bundle.numeric_features,
            categorical_features=self.bundle.categorical_features,
        )
        X = np.asarray(self.bundle.preprocessor.transform(df), dtype=np.float64)
        explainer = self._get_explainer()

        def predict_fn(matrix: np.ndarray) -> np.ndarray:
            return self.bundle.model.predict_proba(np.asarray(matrix, dtype=np.float64))

        exp = explainer.explain_instance(
            data_row=X[0],
            predict_fn=predict_fn,
            num_features=min(num_features * 2, len(self.bundle.transformed_feature_names)),
            num_samples=num_samples,
            labels=(1,),
        )
        raw_list = exp.as_list(label=1)

        # Aggregate encoded categorical rules back to parent feature names
        agg: dict[str, float] = {f: 0.0 for f in self.bundle.required_features}
        rules_by_base: dict[str, list[str]] = {f: [] for f in self.bundle.required_features}
        for rule_text, weight in raw_list:
            base = _map_lime_term_to_base(
                rule_text, self.bundle.required_features, self.bundle.categorical_features
            )
            if base is not None:
                agg[base] += float(weight)
                rules_by_base[base].append(rule_text)

        sorted_items = sorted(agg.items(), key=lambda kv: abs(kv[1]), reverse=True)
        contributions = []
        for feat, val in sorted_items[:num_features]:
            contributions.append(
                {
                    "feature": feat,
                    "value": record.get(feat),
                    "lime_weight": round(float(val), 6),
                    "abs_weight": round(float(abs(val)), 6),
                    "direction": "increases_attack_risk" if val >= 0 else "decreases_attack_risk",
                    "rules": rules_by_base[feat][:3],
                }
            )

        probs = self.bundle.model.predict_proba(X)[0]
        p_attack = float(probs[1])
        cls = 1 if p_attack >= self.bundle.decision_threshold else 0

        return {
            "method": "LIME (LimeTabularExplainer)",
            "space": "local_probability_surrogate",
            "local_r2_score": round(float(exp.score), 6),
            "intercept": round(float(exp.intercept[1]), 6),
            "predicted_class": cls,
            "label": "Attack" if cls == 1 else "Normal",
            "attack_probability": round(p_attack, 6),
            "contributions": contributions,
            "raw_rules": [{"rule": r, "weight": round(float(w), 6)} for r, w in raw_list[:num_features]],
            "all_attributions": {k: round(float(v), 6) for k, v in sorted_items},
            "feature_ranking": [k for k, _ in sorted_items],
        }

