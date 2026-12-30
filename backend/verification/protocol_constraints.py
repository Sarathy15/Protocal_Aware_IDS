"""Protocol-aware constraint engine.

Explicitly distinguishes:
  - mathematical constraints (non-negativity, integer domains, finite bounds)
  - protocol_semantic constraints (TCP/UDP/ICMP header & handshake semantics)
  - dependency constraints (coupled flow rates, mean sizes, zero-packet rules)

Never claims packet-level protocol validation from flow-level summary records.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml


@dataclass
class ConstraintViolation:
    """Single rule violation detected during record validation."""

    rule_id: str
    category: str  # "mathematical", "protocol_semantic", "dependency"
    feature: str
    message: str
    expected: Optional[str] = None
    actual: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "feature": self.feature,
            "message": self.message,
            "expected": self.expected,
            "actual": self.actual,
        }


@dataclass
class ValidationReport:
    """Result of validating a single candidate record against all applicable rules."""

    accepted: bool
    protocol: str
    violations: list[ConstraintViolation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checked_rules_count: int = 0
    scope_note: str = (
        "Flow-level validation only. Packet-level header/flag validation is NOT "
        "claimed when only flow summary features are available."
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "status": "ACCEPTED" if self.accepted else "REJECTED",
            "protocol": self.protocol,
            "violations": [v.to_dict() for v in self.violations],
            "warnings": self.warnings,
            "checked_rules_count": self.checked_rules_count,
            "scope_note": self.scope_note,
        }


class ProtocolConstraintEngine:
    """Loads constraint_rules.yaml and validates candidate network records."""

    def __init__(self, rules_path: Path) -> None:
        self.rules_path = Path(rules_path)
        self.spec: dict[str, Any] = self._load_rules()
        self.rel_tol = float(self.spec.get("relative_tolerance", 0.05))
        self.abs_tol = float(self.spec.get("absolute_tolerance", 1e-3))
        self.bounds: dict[str, dict[str, Any]] = self.spec.get("numerical_bounds", {})
        self.protocol_rules: list[dict[str, Any]] = self.spec.get("protocol_rules", [])
        self.dependency_rules: list[dict[str, Any]] = self.spec.get("dependency_rules", [])

    def _load_rules(self) -> dict[str, Any]:
        if not self.rules_path.is_file():
            raise FileNotFoundError(f"Constraint rules file not found: {self.rules_path}")
        with self.rules_path.open("r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}

    def list_rules(self) -> dict[str, Any]:
        """Return full rule repository for API & dashboard inspection."""
        return {
            "version": self.spec.get("version", "1.0.0"),
            "numerical_bounds": self.bounds,
            "protocol_rules": self.protocol_rules,
            "dependency_rules": self.dependency_rules,
            "relative_tolerance": self.rel_tol,
            "absolute_tolerance": self.abs_tol,
        }

    def _approx_equal(self, a: float, b: float) -> bool:
        return math.isclose(a, b, rel_tol=self.rel_tol, abs_tol=self.abs_tol)

    def validate(self, record: dict[str, Any], check_dependencies: bool = True) -> ValidationReport:
        """Validate a network record against numerical, protocol, and dependency constraints."""
        violations: list[ConstraintViolation] = []
        warnings: list[str] = []
        checked = 0
        proto = str(record.get("proto", "unknown")).strip().lower()

        # A. Numerical bounds (mathematical + packet-header domain bounds)
        for feat, rule in self.bounds.items():
            if feat not in record or record[feat] is None:
                continue
            checked += 1
            cat = str(rule.get("category", "mathematical"))
            try:
                val = float(record[feat])
            except (ValueError, TypeError):
                violations.append(
                    ConstraintViolation(
                        rule_id=f"NUM_{feat.upper()}_TYPE",
                        category=cat,
                        feature=feat,
                        message=f"'{feat}' must be numeric.",
                        expected="finite number",
                        actual=record[feat],
                    )
                )
                continue

            if math.isnan(val) or math.isinf(val):
                violations.append(
                    ConstraintViolation(
                        rule_id=f"NUM_{feat.upper()}_FINITE",
                        category=cat,
                        feature=feat,
                        message=f"'{feat}' must be finite (not NaN/Inf).",
                        expected="finite number",
                        actual=str(record[feat]),
                    )
                )
                continue

            if "min" in rule and val < float(rule["min"]):
                violations.append(
                    ConstraintViolation(
                        rule_id=f"NUM_{feat.upper()}_MIN",
                        category=cat,
                        feature=feat,
                        message=rule.get("description", f"'{feat}' below minimum bound."),
                        expected=f">= {rule['min']}",
                        actual=val,
                    )
                )
            if "max" in rule and val > float(rule["max"]):
                violations.append(
                    ConstraintViolation(
                        rule_id=f"NUM_{feat.upper()}_MAX",
                        category=cat,
                        feature=feat,
                        message=rule.get("description", f"'{feat}' exceeds maximum bound."),
                        expected=f"<= {rule['max']}",
                        actual=val,
                    )
                )
            if rule.get("integer") and abs(val - round(val)) > 1e-6:
                violations.append(
                    ConstraintViolation(
                        rule_id=f"NUM_{feat.upper()}_INT",
                        category="mathematical",
                        feature=feat,
                        message=f"'{feat}' must be an integer count.",
                        expected="integer",
                        actual=val,
                    )
                )

        # B. Protocol-semantic constraints
        tcp_only_feats = ["swin", "dwin", "tcprtt", "synack", "ackdat"]
        if proto in ("udp", "icmp"):
            checked += 1
            for feat in tcp_only_feats:
                if feat in record and record[feat] is not None and float(record[feat]) != 0.0:
                    violations.append(
                        ConstraintViolation(
                            rule_id="PROTO_002" if proto == "udp" else "PROTO_003",
                            category="protocol_semantic",
                            feature=feat,
                            message=f"{proto.upper()} flow cannot carry non-zero TCP-specific feature '{feat}'.",
                            expected="0",
                            actual=record[feat],
                        )
                    )

        if proto == "tcp":
            checked += 1
            state = str(record.get("state", "")).upper()
            spkts = float(record["spkts"]) if record.get("spkts") is not None else None
            sbytes = float(record["sbytes"]) if record.get("sbytes") is not None else None
            if state in ("FIN", "CON") and sbytes is not None and sbytes > 0 and spkts == 0:
                violations.append(
                    ConstraintViolation(
                        rule_id="PROTO_004",
                        category="protocol_semantic",
                        feature="spkts",
                        message="Completed TCP flow with positive source bytes cannot have 0 source packets.",
                        expected=">= 1",
                        actual=spkts,
                    )
                )

        # C. Feature dependency constraints
        if check_dependencies:
            dur = float(record["dur"]) if record.get("dur") is not None else None
            spkts = float(record["spkts"]) if record.get("spkts") is not None else None
            dpkts = float(record["dpkts"]) if record.get("dpkts") is not None else None
            sbytes = float(record["sbytes"]) if record.get("sbytes") is not None else None
            dbytes = float(record["dbytes"]) if record.get("dbytes") is not None else None

            if spkts is not None and sbytes is not None:
                checked += 1
                if spkts == 0 and sbytes > 0:
                    violations.append(
                        ConstraintViolation(
                            rule_id="DEP_007",
                            category="dependency",
                            feature="sbytes",
                            message="Zero source packets cannot carry positive source bytes.",
                            expected="0 when spkts == 0",
                            actual=sbytes,
                        )
                    )

            if dpkts is not None and dbytes is not None:
                checked += 1
                if dpkts == 0 and dbytes > 0:
                    violations.append(
                        ConstraintViolation(
                            rule_id="DEP_008",
                            category="dependency",
                            feature="dbytes",
                            message="Zero destination packets cannot carry positive destination bytes.",
                            expected="0 when dpkts == 0",
                            actual=dbytes,
                        )
                    )

            if dur is not None and spkts is not None and dpkts is not None and record.get("rate") is not None:
                checked += 1
                actual_rate = float(record["rate"])
                total_pkts = spkts + dpkts
                if dur > 0:
                    expected_a = max(total_pkts - 1.0, 0.0) / dur
                    expected_b = total_pkts / dur
                    if not (self._approx_equal(actual_rate, expected_a) or self._approx_equal(actual_rate, expected_b)):
                        violations.append(
                            ConstraintViolation(
                                rule_id="DEP_001",
                                category="dependency",
                                feature="rate",
                                message="Packet rate is inconsistent with (spkts, dpkts, dur).",
                                expected=f"~{expected_a:.3f} or {expected_b:.3f}",
                                actual=round(actual_rate, 3),
                            )
                        )
                elif actual_rate > 0:
                    warnings.append(
                        "dur == 0 with positive rate observed; benchmark datasets sometimes report instantaneous rate."
                    )

            if dur is not None and sbytes is not None and record.get("sload") is not None and dur > 0:
                checked += 1
                actual_sload = float(record["sload"])
                expected_argus = (
                    (sbytes * 8.0 * (spkts - 1.0) / spkts) / dur
                    if (spkts is not None and spkts > 1)
                    else (sbytes * 8.0) / dur
                )
                expected_naive = (sbytes * 8.0) / dur
                if not (self._approx_equal(actual_sload, expected_argus) or self._approx_equal(actual_sload, expected_naive)):
                    ref_sload = expected_argus
                    warnings.append(
                        f"sload ({actual_sload:.2f}) differs from Argus formula 8*sbytes*(spkts-1)/(spkts*dur) ({ref_sload:.2f})."
                    )
                    if ref_sload > 0 and abs(actual_sload - ref_sload) / ref_sload > 0.25:
                        violations.append(
                            ConstraintViolation(
                                rule_id="DEP_002",
                                category="dependency",
                                feature="sload",
                                message="Source bit rate strongly deviates from Argus formula 8*sbytes*(spkts-1)/(spkts*dur).",
                                expected=f"~{ref_sload:.2f}",
                                actual=round(actual_sload, 2),
                            )
                        )

            if dur is not None and dbytes is not None and record.get("dload") is not None and dur > 0:
                checked += 1
                actual_dload = float(record["dload"])
                expected_argus = (
                    (dbytes * 8.0 * (dpkts - 1.0) / dpkts) / dur
                    if (dpkts is not None and dpkts > 1)
                    else (dbytes * 8.0) / dur
                )
                expected_naive = (dbytes * 8.0) / dur
                if not (self._approx_equal(actual_dload, expected_argus) or self._approx_equal(actual_dload, expected_naive)):
                    if expected_argus > 0 and abs(actual_dload - expected_argus) / expected_argus > 0.25:
                        violations.append(
                            ConstraintViolation(
                                rule_id="DEP_003",
                                category="dependency",
                                feature="dload",
                                message="Destination bit rate strongly deviates from Argus formula 8*dbytes*(dpkts-1)/(dpkts*dur).",
                                expected=f"~{expected_argus:.2f}",
                                actual=round(actual_dload, 2),
                            )
                        )

            if spkts is not None and sbytes is not None and record.get("smean") is not None:
                checked += 1
                expected_smean = sbytes / spkts if spkts > 0 else 0.0
                actual_smean = float(record["smean"])
                if not self._approx_equal(actual_smean, expected_smean):
                    violations.append(
                        ConstraintViolation(
                            rule_id="DEP_004",
                            category="dependency",
                            feature="smean",
                            message="Mean source packet size is inconsistent with sbytes / spkts.",
                            expected=f"~{expected_smean:.2f}",
                            actual=round(actual_smean, 2),
                        )
                    )

            if dpkts is not None and dbytes is not None and record.get("dmean") is not None:
                checked += 1
                expected_dmean = dbytes / dpkts if dpkts > 0 else 0.0
                actual_dmean = float(record["dmean"])
                if not self._approx_equal(actual_dmean, expected_dmean):
                    violations.append(
                        ConstraintViolation(
                            rule_id="DEP_005",
                            category="dependency",
                            feature="dmean",
                            message="Mean destination packet size is inconsistent with dbytes / dpkts.",
                            expected=f"~{expected_dmean:.2f}",
                            actual=round(actual_dmean, 2),
                        )
                    )

            if all(record.get(k) is not None for k in ("tcprtt", "synack", "ackdat")):
                checked += 1
                expected_rtt = float(record["synack"]) + float(record["ackdat"])
                actual_rtt = float(record["tcprtt"])
                if not self._approx_equal(actual_rtt, expected_rtt):
                    violations.append(
                        ConstraintViolation(
                            rule_id="DEP_006",
                            category="dependency",
                            feature="tcprtt",
                            message="tcprtt must equal synack + ackdat.",
                            expected=f"~{expected_rtt:.5f}",
                            actual=round(actual_rtt, 5),
                        )
                    )

        return ValidationReport(
            accepted=len(violations) == 0,
            protocol=proto,
            violations=violations,
            warnings=warnings,
            checked_rules_count=checked,
        )

    def recalculate_dependencies(self, record: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        """Coordinated recalculation of mathematically coupled derived flow features."""
        updated = dict(record)
        changed: list[str] = []

        dur = float(updated["dur"]) if updated.get("dur") is not None else None
        spkts = float(updated["spkts"]) if updated.get("spkts") is not None else None
        dpkts = float(updated["dpkts"]) if updated.get("dpkts") is not None else None
        sbytes = float(updated["sbytes"]) if updated.get("sbytes") is not None else None
        dbytes = float(updated["dbytes"]) if updated.get("dbytes") is not None else None

        if spkts is not None and spkts == 0 and sbytes is not None and sbytes > 0:
            updated["sbytes"] = 0
            sbytes = 0.0
            changed.append("sbytes")

        if dpkts is not None and dpkts == 0 and dbytes is not None and dbytes > 0:
            updated["dbytes"] = 0
            dbytes = 0.0
            changed.append("dbytes")

        if "rate" in updated and dur is not None and spkts is not None and dpkts is not None:
            total = spkts + dpkts
            updated["rate"] = (
                round(max(total - 1.0, 0.0) / dur, 6) if dur > 0 and total > 1 else (round(total / dur, 6) if dur > 0 else 0.0)
            )
            changed.append("rate")

        if "sload" in updated and dur is not None and sbytes is not None:
            if dur > 0 and spkts is not None and spkts > 1:
                updated["sload"] = round((sbytes * 8.0 * (spkts - 1.0) / spkts) / dur, 4)
            elif dur > 0:
                updated["sload"] = round((sbytes * 8.0) / dur, 4)
            else:
                updated["sload"] = 0.0
            changed.append("sload")

        if "dload" in updated and dur is not None and dbytes is not None:
            if dur > 0 and dpkts is not None and dpkts > 1:
                updated["dload"] = round((dbytes * 8.0 * (dpkts - 1.0) / dpkts) / dur, 4)
            elif dur > 0:
                updated["dload"] = round((dbytes * 8.0) / dur, 4)
            else:
                updated["dload"] = 0.0
            changed.append("dload")

        if "smean" in updated and spkts is not None and sbytes is not None:
            updated["smean"] = round(sbytes / spkts, 4) if spkts > 0 else 0.0
            changed.append("smean")

        if "dmean" in updated and dpkts is not None and dbytes is not None:
            updated["dmean"] = round(dbytes / dpkts, 4) if dpkts > 0 else 0.0
            changed.append("dmean")

        if all(updated.get(k) is not None for k in ("tcprtt", "synack", "ackdat")):
            updated["tcprtt"] = round(float(updated["synack"]) + float(updated["ackdat"]), 6)
            changed.append("tcprtt")

        return updated, changed

