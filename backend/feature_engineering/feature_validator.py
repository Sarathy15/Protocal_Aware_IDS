"""Feature compatibility & order validator.

Ensures no record is passed to XGBoost unless all required model features are
present, finite, properly typed, and ordered identically to training.
"""

from __future__ import annotations

import math
from typing import Any

from backend.feature_engineering.feature_mapper import MappedFeatures


def validate_model_compatibility(
    mapped: MappedFeatures,
    required_features: list[str],
    numeric_features: list[str],
    categorical_features: list[str],
) -> MappedFeatures:
    """Validate MappedFeatures against the trained model's exact expected schema."""
    combined = mapped.model_ready_features
    missing = [f for f in required_features if f not in combined or combined[f] is None]
    invalid_notes: list[str] = []

    ordered: dict[str, Any] = {}
    if not missing:
        for feat in required_features:
            val = combined[feat]
            if feat in numeric_features:
                try:
                    num = float(val)
                except (ValueError, TypeError):
                    missing.append(feat)
                    invalid_notes.append(f"'{feat}' is non-numeric ({val!r})")
                    continue
                if math.isnan(num) or math.isinf(num):
                    missing.append(feat)
                    invalid_notes.append(f"'{feat}' is NaN/Inf")
                    continue
                ordered[feat] = num
            elif feat in categorical_features:
                text = str(val).strip()
                ordered[feat] = text.lower() if feat in ("proto", "service") else text.upper()
            else:
                ordered[feat] = val

    mapped.missing_required_features = missing
    if missing:
        mapped.compatible = False
        mapped.model_ready_features = ordered
        detail = "; ".join(invalid_notes) if invalid_notes else ""
        mapped.reason = (
            f"UNSUPPORTED for current model — missing or invalid required features: "
            f"{', '.join(missing)}"
            + (f" ({detail})" if detail else "")
        )
    else:
        mapped.compatible = True
        mapped.model_ready_features = ordered
        mapped.reason = "All required model features present and validated."
    return mapped

