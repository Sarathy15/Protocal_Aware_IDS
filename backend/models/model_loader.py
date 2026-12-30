"""Load saved XGBoost model, preprocessing pipeline, and metadata artifacts.

Never trains on application startup and never fabricates predictions when
artifacts are missing or incompatible.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import joblib

from backend.config import Settings

logger = logging.getLogger(__name__)


@dataclass
class ModelBundle:
    """Loaded ML model artifacts and schema metadata."""

    model: Any
    preprocessor: Any
    metadata: dict[str, Any]
    model_path: str
    preprocessor_path: str
    metadata_path: str

    @property
    def version(self) -> str:
        return str(self.metadata.get("model_version", "unknown"))

    @property
    def model_name(self) -> str:
        return str(self.metadata.get("model_name", "XGBoost-IDS"))

    @property
    def required_features(self) -> list[str]:
        return list(self.metadata.get("required_features", []))

    @property
    def numeric_features(self) -> list[str]:
        return list(self.metadata.get("numeric_features", []))

    @property
    def categorical_features(self) -> list[str]:
        return list(self.metadata.get("categorical_features", []))

    @property
    def transformed_feature_names(self) -> list[str]:
        return list(self.metadata.get("transformed_feature_names", []))

    @property
    def decision_threshold(self) -> float:
        return float(self.metadata.get("decision_threshold", 0.5))


class ModelLoadError(RuntimeError):
    """Raised when saved ML artifacts are missing or invalid."""


class ModelManager:
    """Caches and manages the loaded ModelBundle."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.bundle: Optional[ModelBundle] = None
        self.last_error: Optional[str] = None

    def load(self, force_reload: bool = False) -> ModelBundle:
        """Load artifacts from disk; raises ModelLoadError if missing or corrupt."""
        if self.bundle is not None and not force_reload:
            return self.bundle

        model_path: Path = self.settings.resolve_path(self.settings.model_path)
        prep_path: Path = self.settings.resolve_path(self.settings.preprocessor_path)
        meta_path: Path = self.settings.resolve_path(self.settings.model_metadata_path)

        missing = [str(p) for p in (model_path, prep_path, meta_path) if not p.is_file()]
        if missing:
            self.last_error = f"Missing model artifact(s): {', '.join(missing)}"
            self.bundle = None
            raise ModelLoadError(self.last_error)

        try:
            model = joblib.load(model_path)
            preprocessor = joblib.load(prep_path)
            with meta_path.open("r", encoding="utf-8") as fh:
                metadata = json.load(fh)
            if not metadata.get("required_features"):
                raise ModelLoadError("model_metadata.json is missing 'required_features'.")

            self.bundle = ModelBundle(
                model=model,
                preprocessor=preprocessor,
                metadata=metadata,
                model_path=str(model_path),
                preprocessor_path=str(prep_path),
                metadata_path=str(meta_path),
            )
            self.last_error = None
            logger.info(
                "Loaded model '%s' v%s (%d raw features, %d transformed features).",
                self.bundle.model_name,
                self.bundle.version,
                len(self.bundle.required_features),
                len(self.bundle.transformed_feature_names),
            )
            return self.bundle
        except ModelLoadError:
            raise
        except Exception as exc:
            self.last_error = f"Failed to load model artifacts: {exc}"
            self.bundle = None
            raise ModelLoadError(self.last_error) from exc

    def status(self) -> dict[str, Any]:
        """Return model readiness status for health and configuration endpoints."""
        if self.bundle is None:
            try:
                self.load()
            except ModelLoadError as exc:
                return {
                    "loaded": False,
                    "error": str(exc),
                    "model_path": str(self.settings.resolve_path(self.settings.model_path)),
                }

        assert self.bundle is not None
        meta = self.bundle.metadata
        return {
            "loaded": True,
            "model_name": self.bundle.model_name,
            "model_version": self.bundle.version,
            "dataset_name": meta.get("dataset_name"),
            "trained_at": meta.get("trained_at"),
            "required_features": self.bundle.required_features,
            "numeric_features": self.bundle.numeric_features,
            "categorical_features": self.bundle.categorical_features,
            "transformed_feature_count": len(self.bundle.transformed_feature_names),
            "decision_threshold": self.bundle.decision_threshold,
            "metrics": meta.get("test_metrics"),
            "calibration": meta.get("calibration_metrics"),
            "class_labels": meta.get("class_labels", {"0": "Normal", "1": "Attack"}),
        }

