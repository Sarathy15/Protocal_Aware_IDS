"""High-level feature extractor uniting UnifiedEvent -> MappedFeatures -> validation."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from backend.feature_engineering.feature_mapper import FeatureMapper, MappedFeatures
from backend.feature_engineering.feature_validator import validate_model_compatibility
from backend.ingestion.event_normalizer import UnifiedEvent


class FeatureExtractor:
    """Extracts, maps, and validates features for live events and benchmark records."""

    def __init__(self, mapping_path: Path) -> None:
        self.mapper = FeatureMapper(mapping_path)

    def extract_from_event(
        self,
        event: UnifiedEvent,
        required_features: Optional[list[str]] = None,
        numeric_features: Optional[list[str]] = None,
        categorical_features: Optional[list[str]] = None,
    ) -> MappedFeatures:
        mapped = self.mapper.map_event(event)
        if required_features:
            return validate_model_compatibility(
                mapped,
                required_features=required_features,
                numeric_features=numeric_features or [],
                categorical_features=categorical_features or [],
            )
        return mapped

    def extract_from_record(
        self,
        record: dict[str, Any],
        required_features: list[str],
        numeric_features: list[str],
        categorical_features: list[str],
    ) -> MappedFeatures:
        mapped = self.mapper.map_raw_record(record, required_features)
        return validate_model_compatibility(
            mapped,
            required_features=required_features,
            numeric_features=numeric_features,
            categorical_features=categorical_features,
        )

