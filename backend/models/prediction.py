"""Single and batch XGBoost intrusion detection inference."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np

from backend.models.model_loader import ModelBundle
from backend.preprocessing.preprocessing import records_to_ordered_df


@dataclass
class PredictionOutput:
    """Structured inference output for one network record."""

    predicted_class: int  # 0 = Normal, 1 = Attack
    label: str  # "Normal" or "Attack"
    attack_probability: float  # Raw XGBoost P(y=1|x); NOT claimed calibrated unless evaluated
    normal_probability: float
    model_name: str
    model_version: str
    decision_threshold: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "predicted_class": self.predicted_class,
            "label": self.label,
            "attack_probability": round(self.attack_probability, 6),
            "normal_probability": round(self.normal_probability, 6),
            "model_name": self.model_name,
            "model_version": self.model_version,
            "decision_threshold": self.decision_threshold,
            "is_calibrated_confidence": False,
        }


class IDSPredictor:
    """Runs XGBoost inference reusing the exact saved preprocessing pipeline."""

    def __init__(self, bundle: ModelBundle) -> None:
        self.bundle = bundle

    def transform(self, records: list[dict[str, Any]]) -> np.ndarray:
        """Apply saved ColumnTransformer to ordered raw feature dictionaries."""
        df = records_to_ordered_df(
            records,
            required_features=self.bundle.required_features,
            numeric_features=self.bundle.numeric_features,
            categorical_features=self.bundle.categorical_features,
        )
        return np.asarray(self.bundle.preprocessor.transform(df), dtype=np.float64)

    def predict_batch(self, records: list[dict[str, Any]]) -> list[PredictionOutput]:
        """Predict Normal/Attack probabilities for a batch of validated records."""
        if not records:
            return []
        X = self.transform(records)
        probs = self.bundle.model.predict_proba(X)
        threshold = self.bundle.decision_threshold
        outputs: list[PredictionOutput] = []
        for row in probs:
            p_normal = float(row[0])
            p_attack = float(row[1])
            cls = 1 if p_attack >= threshold else 0
            outputs.append(
                PredictionOutput(
                    predicted_class=cls,
                    label="Attack" if cls == 1 else "Normal",
                    attack_probability=p_attack,
                    normal_probability=p_normal,
                    model_name=self.bundle.model_name,
                    model_version=self.bundle.version,
                    decision_threshold=threshold,
                )
            )
        return outputs

    def predict_one(self, record: dict[str, Any]) -> PredictionOutput:
        """Predict Normal/Attack probability for a single validated record."""
        return self.predict_batch([record])[0]

