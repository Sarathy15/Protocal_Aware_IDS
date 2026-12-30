"""Controlled, reproducible, protocol-aware feature modification engine.

All generated records are strictly tagged `is_experimental=True` and NEVER
mixed with real captured network traffic.
"""

from __future__ import annotations

from typing import Any, Optional

import numpy as np

from backend.models.prediction import IDSPredictor
from backend.verification.protocol_constraints import ProtocolConstraintEngine

_INTEGER_FEATURES = frozenset({"spkts", "dpkts", "sbytes", "dbytes", "sttl", "dttl", "swin", "dwin"})


class FeatureModificationEngine:
    """Applies controlled perturbations with optional coordinated dependency updates."""

    def __init__(
        self,
        constraint_engine: ProtocolConstraintEngine,
        predictor: IDSPredictor,
        random_seed: int = 42,
    ) -> None:
        self.constraints = constraint_engine
        self.predictor = predictor
        self.random_seed = random_seed

    def modify_feature(
        self,
        original_record: dict[str, Any],
        feature: str,
        delta_fraction: float = 0.25,
        absolute_delta: Optional[float] = None,
        recalculate_dependencies: bool = True,
        direction: str = "increase",
    ) -> dict[str, Any]:
        """Apply one controlled modification, validate constraints, and compare predictions."""
        orig_pred = self.predictor.predict_one(original_record)
        candidate = dict(original_record)
        if feature not in candidate or candidate[feature] is None:
            raise ValueError(f"Feature '{feature}' is not present in the record.")

        orig_val = candidate[feature]
        if feature in self.predictor.bundle.categorical_features:
            raise ValueError(f"Direct numeric perturbation is not applicable to categorical feature '{feature}'.")

        base_num = float(orig_val)
        sign = 1.0 if direction == "increase" else -1.0
        if absolute_delta is not None:
            new_num = base_num + sign * abs(float(absolute_delta))
        else:
            step = max(abs(base_num) * abs(delta_fraction), 1.0 if feature in _INTEGER_FEATURES else 0.05)
            new_num = base_num + sign * step

        if feature in _INTEGER_FEATURES:
            new_num = float(round(new_num))
        candidate[feature] = int(new_num) if feature in _INTEGER_FEATURES else round(new_num, 6)

        recalculated: list[str] = []
        if recalculate_dependencies:
            candidate, recalculated = self.constraints.recalculate_dependencies(candidate)

        validation = self.constraints.validate(candidate, check_dependencies=True)

        modified_pred = None
        prob_diff = None
        if validation.accepted:
            modified_pred = self.predictor.predict_one(candidate)
            prob_diff = round(modified_pred.attack_probability - orig_pred.attack_probability, 6)

        return {
            "is_experimental": True,
            "target_feature": feature,
            "direction": direction,
            "delta_fraction": delta_fraction,
            "original_value": orig_val,
            "modified_value": candidate[feature],
            "modification_magnitude": round(float(candidate[feature]) - base_num, 6),
            "recalculated_features": recalculated,
            "constraint_status": "ACCEPTED" if validation.accepted else "REJECTED",
            "validation": validation.to_dict(),
            "original_prediction": orig_pred.to_dict(),
            "modified_prediction": modified_pred.to_dict() if modified_pred else None,
            "probability_difference": prob_diff,
            "original_record": original_record,
            "modified_record": candidate,
        }

    def generate_controlled_experiments(
        self,
        original_record: dict[str, Any],
        ranked_features: list[str],
        magnitudes: tuple[float, ...] = (0.15, 0.30, 0.50),
        max_features: int = 5,
    ) -> list[dict[str, Any]]:
        """Generate paired increase/decrease perturbations across top-ranked numeric features."""
        rng = np.random.default_rng(self.random_seed)
        numeric_candidates = [
            f
            for f in ranked_features
            if f in self.predictor.bundle.numeric_features and f in original_record
        ][:max_features]

        experiments: list[dict[str, Any]] = []
        for feat in numeric_candidates:
            for mag in magnitudes:
                jitter = float(rng.uniform(-0.01, 0.01))
                eff_mag = max(0.05, mag + jitter)
                for direction in ("increase", "decrease"):
                    exp = self.modify_feature(
                        original_record=original_record,
                        feature=feat,
                        delta_fraction=round(eff_mag, 4),
                        recalculate_dependencies=True,
                        direction=direction,
                    )
                    experiments.append(exp)
        return experiments

