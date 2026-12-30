"""Separate evaluation of prediction reliability and explanation reliability."""

from __future__ import annotations

from typing import Any, Optional


def assess_reliability(
    prediction_metrics: Optional[dict[str, Any]],
    calibration_metrics: Optional[dict[str, Any]],
    verification_history: list[dict[str, Any]],
) -> dict[str, Any]:
    """Synthesize genuine prediction reliability and explanation reliability reports."""
    pred_status = "UNAVAILABLE"
    pred_limitations: list[str] = []
    pred_recommendations: list[str] = []

    if prediction_metrics and calibration_metrics:
        f1 = float(prediction_metrics.get("f1_score", 0.0))
        auc = float(prediction_metrics.get("roc_auc") or 0.0)
        ece = float(calibration_metrics.get("expected_calibration_error", 1.0))
        brier = float(calibration_metrics.get("brier_score", 1.0))

        if auc >= 0.9 and f1 >= 0.85 and ece <= 0.08:
            pred_status = "HIGH"
        elif auc >= 0.8 and f1 >= 0.75:
            pred_status = "MODERATE"
        else:
            pred_status = "LIMITED"

        if ece > 0.05:
            pred_limitations.append(
                f"Expected Calibration Error (ECE={ece:.4f}) indicates noticeable probability miscalibration."
            )
            pred_recommendations.append(
                "Apply post-hoc Platt scaling (sigmoid) or isotonic calibration on a held-out validation split."
            )
        if brier > 0.15:
            pred_limitations.append(f"Brier Score ({brier:.4f}) suggests elevated probabilistic error.")
        if float(prediction_metrics.get("recall", 1.0)) < 0.85:
            pred_recommendations.append(
                "Review decision threshold or class weighting to reduce missed attacks (false negatives)."
            )
    else:
        pred_limitations.append("Held-out model evaluation and calibration artifacts not yet generated.")

    # Explanation reliability aggregated strictly from real stored verification runs
    total_runs = len(verification_history)
    if total_runs == 0:
        exp_summary = {
            "status": "NO_DATA",
            "total_verification_runs": 0,
            "verified_rate": None,
            "partially_verified_rate": None,
            "unverified_rate": None,
            "mean_directional_consistency": None,
            "mean_shap_lime_overlap": None,
            "mean_perturbation_stability": None,
            "mean_ranking_agreement": None,
        }
        exp_limitations = ["No attribution verification experiments have been executed yet."]
        exp_recommendations = [
            "Run Attribution Verification across diverse Normal and Attack records to quantify explanation reliability."
        ]
    else:
        verified = sum(1 for r in verification_history if r.get("outcome") == "VERIFIED")
        partial = sum(1 for r in verification_history if r.get("outcome") == "PARTIALLY VERIFIED")
        unverified = total_runs - verified - partial

        def _mean(key: str) -> Optional[float]:
            vals = [float(r[key]) for r in verification_history if r.get(key) is not None]
            return round(sum(vals) / len(vals), 6) if vals else None

        m_dc = _mean("directional_consistency")
        m_ov = _mean("shap_lime_top_k_overlap")
        m_ps = _mean("perturbation_stability")
        m_rk = _mean("ranking_agreement_spearman")
        v_rate = verified / total_runs

        if v_rate >= 0.7 and (m_ps or 0.0) >= 0.7:
            exp_status = "HIGH"
        elif (verified + partial) / total_runs >= 0.6:
            exp_status = "MODERATE"
        else:
            exp_status = "LOW"

        exp_summary = {
            "status": exp_status,
            "total_verification_runs": total_runs,
            "verified_count": verified,
            "partially_verified_count": partial,
            "unverified_count": unverified,
            "verified_rate": round(v_rate, 6),
            "partially_verified_rate": round(partial / total_runs, 6),
            "unverified_rate": round(unverified / total_runs, 6),
            "mean_directional_consistency": m_dc,
            "mean_shap_lime_overlap": m_ov,
            "mean_perturbation_stability": m_ps,
            "mean_ranking_agreement": m_rk,
        }
        exp_limitations = []
        exp_recommendations = []
        if total_runs < 10:
            exp_limitations.append(
                f"Small sample size ({total_runs} verification runs); conclusions may have high variance."
            )
            exp_recommendations.append("Run at least 20-50 verification experiments across protocols and classes.")
        if m_ov is not None and m_ov < 0.5:
            exp_limitations.append(
                f"Mean SHAP-LIME top-k overlap ({m_ov:.2f}) indicates local explainer disagreement."
            )
            exp_recommendations.append("Increase LIME num_samples or inspect highly correlated flow rate features.")
        if m_dc is not None and m_dc < 0.6:
            exp_limitations.append(
                f"Mean directional consistency ({m_dc:.2f}) shows tree threshold/baseline effects under finite perturbations."
            )

    return {
        "prediction_reliability": {
            "status": pred_status,
            "metrics": prediction_metrics,
            "calibration": calibration_metrics,
            "limitations": pred_limitations,
            "recommendations": pred_recommendations,
        },
        "explanation_reliability": {
            **exp_summary,
            "limitations": exp_limitations,
            "recommendations": exp_recommendations,
        },
        "separation_note": (
            "Prediction reliability and explanation reliability are intentionally evaluated "
            "independently: a highly accurate classifier can still yield unstable local explanations."
        ),
    }

