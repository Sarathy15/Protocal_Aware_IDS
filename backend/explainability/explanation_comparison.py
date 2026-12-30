"""Quantitative SHAP vs. LIME agreement analysis."""

from __future__ import annotations

from typing import Any

import numpy as np
from scipy.stats import spearmanr


def compare_shap_and_lime(
    shap_result: dict[str, Any],
    lime_result: dict[str, Any],
    top_k: int = 5,
) -> dict[str, Any]:
    """Compare SHAP and LIME rankings and directional signs on the same record."""
    shap_attr: dict[str, float] = shap_result.get("all_attributions", {})
    lime_attr: dict[str, float] = lime_result.get("all_attributions", {})
    common = [f for f in shap_attr.keys() if f in lime_attr]
    if not common:
        return {
            "spearman_rank_correlation": None,
            "top_k_overlap": 0.0,
            "sign_agreement_rate": 0.0,
            "top_k": top_k,
            "common_features": 0,
            "shared_top_features": [],
        }

    shap_abs = np.array([abs(shap_attr[f]) for f in common], dtype=np.float64)
    lime_abs = np.array([abs(lime_attr[f]) for f in common], dtype=np.float64)
    rho, p_val = spearmanr(shap_abs, lime_abs)
    rho_clean = None if np.isnan(rho) else round(float(rho), 6)
    p_clean = None if np.isnan(p_val) else round(float(p_val), 6)

    shap_top = [f for f in shap_result.get("feature_ranking", []) if f in common][:top_k]
    lime_top = [f for f in lime_result.get("feature_ranking", []) if f in common][:top_k]
    shared_top = [f for f in shap_top if f in lime_top]
    overlap = len(shared_top) / max(1, min(top_k, len(common)))

    # Directional sign agreement over non-zero features in top_k union
    sign_candidates = list(dict.fromkeys(shap_top + lime_top))
    comparable = [f for f in sign_candidates if shap_attr[f] != 0 and lime_attr[f] != 0]
    if comparable:
        agree = sum(1 for f in comparable if (shap_attr[f] > 0) == (lime_attr[f] > 0))
        sign_rate = agree / len(comparable)
    else:
        sign_rate = 0.0

    rows = []
    for f in sorted(common, key=lambda name: abs(shap_attr[name]), reverse=True):
        s_val = float(shap_attr[f])
        l_val = float(lime_attr[f])
        rows.append(
            {
                "feature": f,
                "shap_value": round(s_val, 6),
                "lime_weight": round(l_val, 6),
                "sign_match": (s_val >= 0) == (l_val >= 0) if (s_val != 0 and l_val != 0) else None,
            }
        )

    return {
        "spearman_rank_correlation": rho_clean,
        "spearman_p_value": p_clean,
        "top_k": top_k,
        "top_k_overlap": round(float(overlap), 6),
        "shared_top_features": shared_top,
        "sign_agreement_rate": round(float(sign_rate), 6),
        "common_features": len(common),
        "feature_comparison": rows,
        "shap_top_k": shap_top,
        "lime_top_k": lime_top,
    }

