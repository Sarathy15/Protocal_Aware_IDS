"""Configurable feature mapping loader and Zeek/Suricata -> schema mapper.

Maintains a strict four-way distinction:
  1. captured_features: directly extracted from sensor event
  2. derived_features: mathematically computed from captured features
  3. unavailable_features: required/known features absent from the event
  4. model_ready_features: ordered dict matching the trained model schema (or incomplete)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from backend.ingestion.event_normalizer import UnifiedEvent


@dataclass
class MappedFeatures:
    """Structured output of feature mapping with full provenance transparency."""

    captured_features: dict[str, Any] = field(default_factory=dict)
    derived_features: dict[str, Any] = field(default_factory=dict)
    unavailable_features: list[str] = field(default_factory=list)
    model_ready_features: dict[str, Any] = field(default_factory=dict)
    mapping_warnings: list[str] = field(default_factory=list)
    compatible: bool = False
    missing_required_features: list[str] = field(default_factory=list)
    reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "captured_features": self.captured_features,
            "derived_features": self.derived_features,
            "unavailable_features": self.unavailable_features,
            "model_ready_features": self.model_ready_features,
            "mapping_warnings": self.mapping_warnings,
            "compatible": self.compatible,
            "missing_required_features": self.missing_required_features,
            "reason": self.reason,
        }


class FeatureMapper:
    """Loads feature_mapping.yaml and maps events without silent imputation."""

    def __init__(self, mapping_path: Path) -> None:
        self.mapping_path = Path(mapping_path)
        self.spec: dict[str, Any] = self._load_spec()
        self.feature_defs: list[dict[str, Any]] = self.spec.get("features", [])
        self.feature_by_name: dict[str, dict[str, Any]] = {
            f["name"]: f for f in self.feature_defs
        }
        self.zeek_to_unsw_state: dict[str, str] = self.spec.get("zeek_to_unsw_state", {})

    def _load_spec(self) -> dict[str, Any]:
        if not self.mapping_path.is_file():
            raise FileNotFoundError(f"Feature mapping file not found: {self.mapping_path}")
        with self.mapping_path.open("r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}

    def map_event(self, event: UnifiedEvent) -> MappedFeatures:
        """Map a UnifiedEvent into captured, derived, and unavailable feature groups."""
        captured: dict[str, Any] = {}
        derived: dict[str, Any] = {}
        unavailable: list[str] = []
        warnings: list[str] = []

        # Directly captured flow fields
        if event.duration is not None and event.duration >= 0:
            captured["dur"] = float(event.duration)
        if event.protocol:
            captured["proto"] = str(event.protocol).lower().strip()
        if event.service is not None:
            captured["service"] = str(event.service).lower().strip()
        else:
            # Explicit "-" token matches UNSW-NB15's representation for undetected service
            captured["service"] = "-"
            warnings.append("Application service not identified by sensor; recorded as '-'.")
        if event.orig_pkts is not None and event.orig_pkts >= 0:
            captured["spkts"] = int(event.orig_pkts)
        if event.resp_pkts is not None and event.resp_pkts >= 0:
            captured["dpkts"] = int(event.resp_pkts)
        if event.orig_bytes is not None and event.orig_bytes >= 0:
            captured["sbytes"] = int(event.orig_bytes)
        if event.resp_bytes is not None and event.resp_bytes >= 0:
            captured["dbytes"] = int(event.resp_bytes)

        # Approximate state mapping (explicitly flagged as derived, not equivalent)
        if event.conn_state:
            if event.source == "zeek":
                mapped_state = self.zeek_to_unsw_state.get(event.conn_state)
                if mapped_state:
                    derived["state"] = mapped_state
                    warnings.append(
                        f"Zeek conn_state='{event.conn_state}' approximately mapped to "
                        f"UNSW state='{mapped_state}' (semantics differ from Argus)."
                    )
                else:
                    derived["state"] = "OTH"
                    warnings.append(
                        f"Unrecognized Zeek conn_state='{event.conn_state}' mapped to 'OTH'."
                    )
            else:
                derived["state"] = str(event.conn_state).upper()

        # Mathematically justified derived features (ONLY computed if all inputs exist)
        dur = captured.get("dur")
        spkts = captured.get("spkts")
        dpkts = captured.get("dpkts")
        sbytes = captured.get("sbytes")
        dbytes = captured.get("dbytes")

        if dur is not None and spkts is not None and dpkts is not None:
            total_pkts = spkts + dpkts
            if dur > 0:
                derived["rate"] = float(max(total_pkts - 1, 0) / dur) if total_pkts > 1 else float(total_pkts / dur)
            else:
                derived["rate"] = 0.0

        if dur is not None and sbytes is not None:
            if dur > 0 and spkts is not None and spkts > 1:
                derived["sload"] = float((sbytes * 8.0 * (spkts - 1.0) / spkts) / dur)
            elif dur > 0:
                derived["sload"] = float((sbytes * 8.0) / dur)
            else:
                derived["sload"] = 0.0

        if dur is not None and dbytes is not None:
            if dur > 0 and dpkts is not None and dpkts > 1:
                derived["dload"] = float((dbytes * 8.0 * (dpkts - 1.0) / dpkts) / dur)
            elif dur > 0:
                derived["dload"] = float((dbytes * 8.0) / dur)
            else:
                derived["dload"] = 0.0

        if sbytes is not None and spkts is not None:
            derived["smean"] = float(sbytes / spkts) if spkts > 0 else 0.0

        if dbytes is not None and dpkts is not None:
            derived["dmean"] = float(dbytes / dpkts) if dpkts > 0 else 0.0

        combined = {**captured, **derived}
        for feat in self.feature_defs:
            name = feat["name"]
            if name not in combined:
                unavailable.append(name)

        return MappedFeatures(
            captured_features=captured,
            derived_features=derived,
            unavailable_features=unavailable,
            model_ready_features=combined,
            mapping_warnings=warnings,
        )

    def map_raw_record(self, record: dict[str, Any], required_features: list[str]) -> MappedFeatures:
        """Map a direct benchmark/API feature dictionary against required model features."""
        captured: dict[str, Any] = {}
        derived: dict[str, Any] = {}
        unavailable: list[str] = []
        warnings: list[str] = []

        for name in required_features:
            if name in record and record[name] is not None and record[name] != "":
                val = record[name]
                fdef = self.feature_by_name.get(name, {})
                if fdef.get("dtype") in ("int", "float"):
                    try:
                        val = float(val) if fdef.get("dtype") == "float" else int(round(float(val)))
                    except (ValueError, TypeError):
                        unavailable.append(name)
                        warnings.append(f"Feature '{name}' could not be converted to {fdef.get('dtype')}.")
                        continue
                else:
                    val = str(val).strip().lower() if name in ("proto", "service") else str(val).strip()
                if fdef.get("category") == "derived":
                    derived[name] = val
                else:
                    captured[name] = val
            else:
                unavailable.append(name)

        # Compute derivable features if missing from direct payload
        dur = captured.get("dur")
        spkts = captured.get("spkts")
        dpkts = captured.get("dpkts")
        sbytes = captured.get("sbytes")
        dbytes = captured.get("dbytes")

        def _try_derive(feat_name: str, val: float) -> None:
            if feat_name in required_features and feat_name in unavailable:
                derived[feat_name] = val
                unavailable.remove(feat_name)
                warnings.append(f"Derived '{feat_name}' mathematically from flow counts.")

        if dur is not None and spkts is not None and dpkts is not None:
            total = spkts + dpkts
            _try_derive("rate", float(max(total - 1, 0) / dur) if dur > 0 and total > 1 else (float(total / dur) if dur > 0 else 0.0))
        if dur is not None and sbytes is not None:
            val_sload = float((sbytes * 8.0 * (spkts - 1.0) / spkts) / dur) if (dur > 0 and spkts is not None and spkts > 1) else (float((sbytes * 8.0) / dur) if dur > 0 else 0.0)
            _try_derive("sload", val_sload)
        if dur is not None and dbytes is not None:
            val_dload = float((dbytes * 8.0 * (dpkts - 1.0) / dpkts) / dur) if (dur > 0 and dpkts is not None and dpkts > 1) else (float((dbytes * 8.0) / dur) if dur > 0 else 0.0)
            _try_derive("dload", val_dload)
        if sbytes is not None and spkts is not None:
            _try_derive("smean", float(sbytes / spkts) if spkts > 0 else 0.0)
        if dbytes is not None and dpkts is not None:
            _try_derive("dmean", float(dbytes / dpkts) if dpkts > 0 else 0.0)

        combined = {**captured, **derived}
        return MappedFeatures(
            captured_features=captured,
            derived_features=derived,
            unavailable_features=unavailable,
            model_ready_features=combined,
            mapping_warnings=warnings,
        )

