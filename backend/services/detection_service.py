"""Detection, explainability, and reliability orchestration service."""

from __future__ import annotations

import logging
import uuid
from typing import Any

from backend.database.database import SessionLocal
from backend.database.models import (
    DetectionResult,
    ExplanationResult,
    ModificationExperiment,
    ReliabilityResult,
    VerificationResult,
)
from backend.reliability.reliability_assessment import assess_reliability
from backend.services.container import AppContainer

logger = logging.getLogger(__name__)


class DetectionService:
    """Handles validated prediction, batch scoring, and DB persistence."""

    def __init__(self, container: AppContainer) -> None:
        self.c = container

    def predict_record(self, record: dict[str, Any], source: str = "api") -> dict[str, Any]:
        bundle = self.c.model_manager.load()
        mapped = self.c.feature_extractor.extract_from_record(
            record,
            required_features=bundle.required_features,
            numeric_features=bundle.numeric_features,
            categorical_features=bundle.categorical_features,
        )
        detection_id = str(uuid.uuid4())

        if not mapped.compatible:
            result = {
                "detection_id": detection_id,
                "source": source,
                "compatible": False,
                "label": "Unsupported",
                "reason": mapped.reason,
                "missing_required_features": mapped.missing_required_features,
                "feature_mapping": mapped.to_dict(),
                "prediction": None,
            }
            self._save_detection(detection_id, source, mapped.model_ready_features, False, mapped.reason, None)
            return result

        pred = self.c.get_predictor().predict_one(mapped.model_ready_features)
        pred_dict = pred.to_dict()
        self._save_detection(
            detection_id,
            source,
            mapped.model_ready_features,
            True,
            mapped.reason,
            pred_dict,
        )
        return {
            "detection_id": detection_id,
            "source": source,
            "compatible": True,
            "label": pred_dict["label"],
            "reason": mapped.reason,
            "feature_mapping": mapped.to_dict(),
            "prediction": pred_dict,
        }

    def predict_batch(self, records: list[dict[str, Any]], source: str = "batch") -> dict[str, Any]:
        results = [self.predict_record(rec, source=source) for rec in records]
        attacks = sum(1 for r in results if r["label"] == "Attack")
        normals = sum(1 for r in results if r["label"] == "Normal")
        unsupported = sum(1 for r in results if r["label"] == "Unsupported")
        return {
            "total": len(results),
            "attack_count": attacks,
            "normal_count": normals,
            "unsupported_count": unsupported,
            "results": results,
        }

    def _save_detection(
        self,
        detection_id: str,
        source: str,
        features: dict[str, Any],
        compatible: bool,
        reason: str | None,
        pred_dict: dict[str, Any] | None,
    ) -> None:
        if not self.c.db_connected:
            return
        try:
            with SessionLocal() as db:
                db.add(
                    DetectionResult(
                        detection_id=detection_id,
                        source=source,
                        input_features=features,
                        compatible=compatible,
                        compatibility_reason=reason,
                        predicted_class=pred_dict["predicted_class"] if pred_dict else None,
                        label=pred_dict["label"] if pred_dict else "Unsupported",
                        attack_probability=pred_dict["attack_probability"] if pred_dict else None,
                        normal_probability=pred_dict["normal_probability"] if pred_dict else None,
                        model_name=pred_dict["model_name"] if pred_dict else "XGBoost-IDS",
                        model_version=pred_dict["model_version"] if pred_dict else "unavailable",
                        decision_threshold=pred_dict["decision_threshold"] if pred_dict else 0.5,
                    )
                )
                db.commit()
        except Exception as exc:
            logger.warning("Failed storing detection result: %s", exc)


class VerificationService:
    """Persists verification runs, controlled experiments, and reliability reports."""

    def __init__(self, container: AppContainer) -> None:
        self.c = container

    def save_explanation(self, method: str, record: dict[str, Any], result: dict[str, Any]) -> None:
        if not self.c.db_connected:
            return
        ranking = result.get("feature_ranking") or []
        top_feat = ranking[0] if ranking else None
        try:
            with SessionLocal() as db:
                db.add(
                    ExplanationResult(
                        explanation_id=str(uuid.uuid4()),
                        method=method,
                        input_features=record,
                        result_json=result,
                        top_feature=top_feat,
                    )
                )
                db.commit()
        except Exception as exc:
            logger.warning("Failed storing explanation: %s", exc)

    def run_and_save_verification(
        self,
        record: dict[str, Any],
        max_features: int = 5,
        magnitudes: tuple[float, ...] = (0.15, 0.30, 0.50),
        lime_num_samples: int = 400,
    ) -> dict[str, Any]:
        engine = self.c.get_verification_engine()
        report = engine.verify_record(
            record=record,
            max_features=max_features,
            magnitudes=magnitudes,
            lime_num_samples=lime_num_samples,
        )
        verification_id = str(uuid.uuid4())
        report["verification_id"] = verification_id

        if self.c.db_connected:
            try:
                metrics = report["summary_metrics"]
                orig = report["original_prediction"]
                with SessionLocal() as db:
                    vr = VerificationResult(
                        verification_id=verification_id,
                        outcome=report["outcome"],
                        original_label=orig["label"],
                        original_attack_prob=orig["attack_probability"],
                        total_experiments=metrics["total_experiments"],
                        valid_experiments=metrics["valid_experiments"],
                        rejected_experiments=metrics["rejected_experiments"],
                        directional_consistency=metrics["directional_consistency"],
                        ranking_agreement_spearman=metrics["ranking_agreement_spearman"],
                        shap_lime_top_k_overlap=metrics["shap_lime_top_k_overlap"],
                        perturbation_stability=metrics["perturbation_stability"],
                        input_record=record,
                        report_json=report,
                    )
                    db.add(vr)
                    db.flush()

                    for exp in report["experiments"]:
                        db.add(
                            ModificationExperiment(
                                verification_result_id=vr.id,
                                target_feature=exp["target_feature"],
                                direction=exp["direction"],
                                original_value=float(exp["original_value"]),
                                modified_value=float(exp["modified_value"]),
                                modification_magnitude=float(exp["modification_magnitude"]),
                                constraint_status=exp["constraint_status"],
                                rejection_reasons=exp["validation"]["violations"],
                                original_label=exp["original_prediction"]["label"],
                                modified_label=exp["modified_prediction"]["label"]
                                if exp["modified_prediction"]
                                else None,
                                original_prob=float(exp["original_prediction"]["attack_probability"]),
                                modified_prob=float(exp["modified_prediction"]["attack_probability"])
                                if exp["modified_prediction"]
                                else None,
                                probability_difference=exp["probability_difference"],
                                recalculated_features=exp["recalculated_features"],
                                is_experimental=True,
                            )
                        )
                    db.commit()
            except Exception as exc:
                logger.warning("Failed storing verification report: %s", exc)

        return report

    def compute_and_save_reliability(self, persist: bool = False) -> dict[str, Any]:
        model_status = self.c.model_manager.status()
        pred_metrics = model_status.get("metrics") if model_status.get("loaded") else None
        cal_metrics = model_status.get("calibration") if model_status.get("loaded") else None

        history: list[dict[str, Any]] = []
        if self.c.db_connected:
            try:
                with SessionLocal() as db:
                    rows = (
                        db.query(VerificationResult)
                        .order_by(VerificationResult.created_at.desc())
                        .limit(500)
                        .all()
                    )
                    history = [
                        {
                            "outcome": r.outcome,
                            "directional_consistency": r.directional_consistency,
                            "ranking_agreement_spearman": r.ranking_agreement_spearman,
                            "shap_lime_top_k_overlap": r.shap_lime_top_k_overlap,
                            "perturbation_stability": r.perturbation_stability,
                        }
                        for r in rows
                    ]
            except Exception as exc:
                logger.warning("Failed reading verification history: %s", exc)

        report = assess_reliability(pred_metrics, cal_metrics, history)
        if persist and self.c.db_connected:
            try:
                with SessionLocal() as db:
                    db.add(
                        ReliabilityResult(
                            assessment_id=str(uuid.uuid4()),
                            prediction_status=report["prediction_reliability"]["status"],
                            explanation_status=report["explanation_reliability"]["status"],
                            brier_score=(cal_metrics or {}).get("brier_score"),
                            expected_calibration_error=(cal_metrics or {}).get(
                                "expected_calibration_error"
                            ),
                            verification_runs_count=len(history),
                            report_json=report,
                        )
                    )
                    db.commit()
            except Exception as exc:
                logger.warning("Failed persisting reliability report: %s", exc)
        return report

