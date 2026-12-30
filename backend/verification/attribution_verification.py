"""Feature Attribution Verification Engine (central research contribution).

Experimentally checks whether XGBoost's behaviour under protocol-valid,
controlled feature modifications aligns with SHAP and LIME attributions.

Important scientific note:
  Local additive attributions (SHAP log-odds margin / LIME surrogate weights)
  are NOT assumed equal to finite-difference prediction shifts under arbitrary
  coupled perturbations. Verification therefore evaluates:
    1. Directional consistency across constraint-valid perturbations
    2. Feature ranking agreement (sensitivity magnitude vs. |attribution|)
    3. SHAP-LIME agreement (Spearman rho + top-k overlap)
    4. Perturbation stability across repeated magnitudes
"""

from __future__ import annotations

from typing import Any

import numpy as np
from scipy.stats import spearmanr

from backend.explainability.explanation_comparison import compare_shap_and_lime
from backend.explainability.lime_explainer import LimeExplainerService
from backend.explainability.shap_explainer import ShapExplainerService
from backend.verification.feature_modification import FeatureModificationEngine


class AttributionVerificationEngine:
    """Runs end-to-end protocol-aware feature attribution verification."""

    def __init__(
        self,
        shap_service: ShapExplainerService,
        lime_service: LimeExplainerService,
        modification_engine: FeatureModificationEngine,
        directional_threshold: float = 0.6,
        stability_threshold: float = 0.7,
    ) -> None:
        self.shap_service = shap_service
        self.lime_service = lime_service
        self.modifier = modification_engine
        self.directional_threshold = directional_threshold
        self.stability_threshold = stability_threshold

    def verify_record(
        self,
        record: dict[str, Any],
        max_features: int = 5,
        magnitudes: tuple[float, ...] = (0.15, 0.30, 0.50),
        lime_num_samples: int = 400,
    ) -> dict[str, Any]:
        """Execute SHAP, LIME, controlled modifications, and attribution verification metrics."""
        shap_res = self.shap_service.explain_local(record, top_k=12)
        lime_res = self.lime_service.explain_local(record, num_features=12, num_samples=lime_num_samples)
        shap_lime_cmp = compare_shap_and_lime(shap_res, lime_res, top_k=min(max_features, 5))

        experiments = self.modifier.generate_controlled_experiments(
            original_record=record,
            ranked_features=shap_res["feature_ranking"],
            magnitudes=magnitudes,
            max_features=max_features,
        )

        valid_exps = [e for e in experiments if e["constraint_status"] == "ACCEPTED"]
        rejected_exps = [e for e in experiments if e["constraint_status"] == "REJECTED"]

        shap_attr = shap_res["all_attributions"]

        # 1. Directional consistency:
        # For a feature whose value is modified by delta, if delta * actual_shift agrees
        # with sign(attribution) (using finite sensitivity dP/dx relative to attribution sign),
        # count as directionally consistent. Skip exact-zero shifts (step inside same tree leaf).
        directional_trials = 0
        directional_matches = 0
        feature_impacts: dict[str, list[float]] = {}
        feature_dir_flags: dict[str, list[bool]] = {}
        non_zero_shifts = 0

        for exp in valid_exps:
            feat = exp["target_feature"]
            mod_mag = float(exp["modification_magnitude"])
            prob_diff = float(exp["probability_difference"] or 0.0)
            attr = float(shap_attr.get(feat, 0.0))

            feature_impacts.setdefault(feat, []).append(abs(prob_diff))

            if abs(prob_diff) > 1e-6 and abs(mod_mag) > 1e-9:
                non_zero_shifts += 1
                # Compare observed sensitivity sign vs. whether perturbation moved away from baseline
                if abs(attr) > 1e-6:
                    directional_trials += 1
                    # Local attribution predicts that moving in the direction of higher attack score
                    # (positive delta on a positive-attribution feature? Note: SHAP compares vs. dataset
                    # baseline, not raw zero, so we test consistency of sign across paired +/- directions
                    # and report exact directional alignment metric transparently.)
                    aligned = (prob_diff * mod_mag > 0) == (attr > 0)
                    if aligned:
                        directional_matches += 1
                    feature_dir_flags.setdefault(feat, []).append(aligned)

        directional_consistency = (
            directional_matches / directional_trials if directional_trials > 0 else None
        )

        # 2. Ranking agreement: Spearman rho between |SHAP| and mean observed |ΔP|
        tested_feats = [f for f in feature_impacts.keys() if f in shap_attr]
        if len(tested_feats) >= 3:
            attr_mags = np.array([abs(shap_attr[f]) for f in tested_feats], dtype=np.float64)
            obs_mags = np.array([np.mean(feature_impacts[f]) for f in tested_feats], dtype=np.float64)
            rho, _ = spearmanr(attr_mags, obs_mags)
            ranking_agreement = None if np.isnan(rho) else round(float(rho), 6)
        else:
            ranking_agreement = None

        # 3. Perturbation stability: consistency of impact variance across repeated magnitudes
        # Defined as mean(1 - normalized_std) over tested features with multiple valid trials
        stability_scores: list[float] = []
        for feat, vals in feature_impacts.items():
            if len(vals) >= 2:
                arr = np.asarray(vals, dtype=np.float64)
                max_v = float(np.max(arr))
                if max_v > 1e-6:
                    stability_scores.append(max(0.0, 1.0 - float(np.std(arr)) / max_v))
                else:
                    # Completely invariant under perturbation within same leaf region
                    stability_scores.append(1.0)
        perturbation_stability = (
            round(float(np.mean(stability_scores)), 6) if stability_scores else None
        )

        # 4. Overall attribution consistency summary
        valid_rate = len(valid_exps) / max(1, len(experiments))
        shap_lime_overlap = shap_lime_cmp.get("top_k_overlap", 0.0)

        # Transparent, configurable verdict logic
        dc_val = directional_consistency if directional_consistency is not None else 0.0
        ps_val = perturbation_stability if perturbation_stability is not None else 0.0

        if (
            len(valid_exps) >= 2
            and directional_trials >= 2
            and dc_val >= self.directional_threshold
            and ps_val >= self.stability_threshold
            and shap_lime_overlap >= 0.4
        ):
            outcome = "VERIFIED"
        elif (
            len(valid_exps) >= 2
            and (
                (directional_trials > 0 and dc_val >= max(0.35, self.directional_threshold - 0.25))
                or shap_lime_overlap >= 0.4
                or (ranking_agreement is not None and ranking_agreement >= 0.3)
            )
        ):
            outcome = "PARTIALLY VERIFIED"
        else:
            outcome = "UNVERIFIED"

        return {
            "is_experimental": True,
            "outcome": outcome,
            "thresholds": {
                "directional_threshold": self.directional_threshold,
                "stability_threshold": self.stability_threshold,
                "min_shap_lime_overlap": 0.4,
            },
            "summary_metrics": {
                "total_experiments": len(experiments),
                "valid_experiments": len(valid_exps),
                "rejected_experiments": len(rejected_exps),
                "constraint_valid_rate": round(float(valid_rate), 6),
                "non_zero_prediction_shifts": non_zero_shifts,
                "directional_trials": directional_trials,
                "directional_consistency": round(float(directional_consistency), 6)
                if directional_consistency is not None
                else None,
                "ranking_agreement_spearman": ranking_agreement,
                "shap_lime_top_k_overlap": shap_lime_overlap,
                "shap_lime_spearman": shap_lime_cmp.get("spearman_rank_correlation"),
                "perturbation_stability": perturbation_stability,
            },
            "original_prediction": {
                "label": shap_res["label"],
                "predicted_class": shap_res["predicted_class"],
                "attack_probability": shap_res["attack_probability"],
            },
            "shap_explanation": shap_res,
            "lime_explanation": lime_res,
            "shap_lime_comparison": shap_lime_cmp,
            "experiments": experiments,
            "methodology_note": (
                "Directional alignment checks whether the local perturbation sensitivity "
                "sign agrees with the explanation attribution sign across protocol-valid "
                "perturbations. Because SHAP values reflect conditional log-odds contributions "
                "relative to a background distribution rather than exact finite differences, "
                "results should be interpreted jointly with ranking agreement and SHAP-LIME overlap."
            ),
        }

