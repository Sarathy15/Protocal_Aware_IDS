"""Exportable CSV and PDF reports, plus dashboard overview & system config routes."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.lib import colors
from sqlalchemy.orm import Session

from backend.database.database import get_db
from backend.database.models import (
    DetectionResult,
    NetworkEvent,
    ThreatIntelligence,
    VerificationResult,
)
from backend.services.container import get_container
from backend.services.detection_service import VerificationService

router = APIRouter(prefix="/api", tags=["Reports & Overview"])


def _csv_response(filename: str, headers: list[str], rows: list[list]) -> StreamingResponse:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    writer.writerows(rows)
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _pdf_response(filename: str, title: str, sections: list[tuple[str, list[list[str]]]]) -> StreamingResponse:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, title=title)
    styles = getSampleStyleSheet()
    story = [
        Paragraph(title, styles["Title"]),
        Paragraph(f"Generated: {datetime.now(timezone.utc).isoformat()}", styles["Normal"]),
        Spacer(1, 14),
    ]
    for sec_title, table_rows in sections:
        story.append(Paragraph(sec_title, styles["Heading2"]))
        if table_rows:
            tbl = Table(table_rows, repeatRows=1)
            tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
                    ]
                )
            )
            story.append(tbl)
        else:
            story.append(Paragraph("No records available.", styles["Normal"]))
        story.append(Spacer(1, 12))
    doc.build(story)
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/overview")
def get_overview(db: Session = Depends(get_db)) -> dict:
    """Real aggregated dashboard metrics directly from backend database & model artifacts."""
    c = get_container()
    model_info = c.model_manager.status()
    stats = {
        "total_events": 0,
        "total_detections": 0,
        "normal_count": 0,
        "attack_count": 0,
        "unsupported_count": 0,
        "verification_runs": 0,
        "verified_runs": 0,
        "threat_lookups": 0,
        "recent_events": [],
        "protocol_distribution": [],
    }
    if c.db_connected:
        stats["total_events"] = db.query(NetworkEvent).count()
        stats["total_detections"] = db.query(DetectionResult).count()
        stats["normal_count"] = db.query(DetectionResult).filter_by(label="Normal").count()
        stats["attack_count"] = db.query(DetectionResult).filter_by(label="Attack").count()
        stats["unsupported_count"] = db.query(DetectionResult).filter_by(label="Unsupported").count()
        stats["verification_runs"] = db.query(VerificationResult).count()
        stats["verified_runs"] = db.query(VerificationResult).filter_by(outcome="VERIFIED").count()
        stats["threat_lookups"] = db.query(ThreatIntelligence).count()

        recent = db.query(NetworkEvent).order_by(NetworkEvent.timestamp.desc()).limit(10).all()
        stats["recent_events"] = [
            {
                "event_id": r.event_id,
                "source": r.source,
                "event_type": r.event_type,
                "timestamp": r.timestamp.isoformat(),
                "src_ip": r.src_ip,
                "dst_ip": r.dst_ip,
                "protocol": r.protocol,
                "alert_signature": r.alert_signature,
                "label": r.detections[-1].label if r.detections else "Pending",
                "attack_probability": r.detections[-1].attack_probability if r.detections else None,
            }
            for r in recent
        ]

        proto_counts: dict[str, int] = {}
        for (p,) in db.query(NetworkEvent.protocol).limit(5000).all():
            proto_counts[p or "unknown"] = proto_counts.get(p or "unknown", 0) + 1
        stats["protocol_distribution"] = [
            {"protocol": k.upper(), "count": v} for k, v in sorted(proto_counts.items(), key=lambda x: -x[1])
        ]

    return {
        "monitoring_active": c.monitoring_active,
        "database_connected": c.db_connected,
        "database_error": c.db_error,
        "model": model_info,
        "sensors": {
            "zeek": c.zeek.status().__dict__,
            "suricata": c.suricata.status().__dict__,
        },
        "threat_intel_providers": c.threat_intel.provider_status(),
        **stats,
    }


@router.get("/system/config")
def get_system_config() -> dict:
    c = get_container()
    s = c.settings
    return {
        "app_name": s.app_name,
        "app_env": s.app_env,
        "network_interface": s.network_interface,
        "use_wsl_for_sensors": s.use_wsl_for_sensors,
        "wsl_distro": s.wsl_distro,
        "poll_interval_seconds": s.poll_interval_seconds,
        "database": {
            "connected": c.db_connected,
            "dialect": s.database_url.split("://", 1)[0],
            "error": c.db_error,
        },
        "sensors": {
            "zeek": c.zeek.status().__dict__,
            "suricata": c.suricata.status().__dict__,
        },
        "model": c.model_manager.status(),
        "threat_intel": c.threat_intel.provider_status(),
        "verification_thresholds": {
            "directional_threshold": s.verification_directional_threshold,
            "stability_threshold": s.verification_stability_threshold,
            "random_seed": s.random_seed,
        },
        "feature_mapping_schema": c.feature_extractor.mapper.spec.get("schema_name"),
    }


@router.get("/reports/detection")
def export_detection_report(
    format: str = Query(default="csv", pattern="^(csv|pdf)$"),
    db: Session = Depends(get_db),
):
    c = get_container()
    rows = db.query(DetectionResult).order_by(DetectionResult.created_at.desc()).limit(500).all() if c.db_connected else []
    headers = ["detection_id", "source", "label", "attack_prob", "compatible", "model_version", "created_at"]
    data = [
        [
            r.detection_id[:12],
            r.source,
            r.label,
            f"{r.attack_probability:.4f}" if r.attack_probability is not None else "N/A",
            str(r.compatible),
            r.model_version,
            r.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        ]
        for r in rows
    ]
    if format == "pdf":
        return _pdf_response("detection_report.pdf", "IDS Detection Report", [("Recent Detections", [headers] + data[:50])])
    return _csv_response("detection_report.csv", headers, data)


@router.get("/reports/verification")
def export_verification_report(
    format: str = Query(default="csv", pattern="^(csv|pdf)$"),
    db: Session = Depends(get_db),
):
    c = get_container()
    rows = db.query(VerificationResult).order_by(VerificationResult.created_at.desc()).limit(200).all() if c.db_connected else []
    headers = ["id", "outcome", "label", "valid/total", "dir_consistency", "shap_lime_overlap", "stability", "created_at"]
    data = [
        [
            r.verification_id[:12],
            r.outcome,
            r.original_label,
            f"{r.valid_experiments}/{r.total_experiments}",
            f"{r.directional_consistency:.3f}" if r.directional_consistency is not None else "N/A",
            f"{r.shap_lime_top_k_overlap:.3f}" if r.shap_lime_top_k_overlap is not None else "N/A",
            f"{r.perturbation_stability:.3f}" if r.perturbation_stability is not None else "N/A",
            r.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        ]
        for r in rows
    ]
    if format == "pdf":
        return _pdf_response("verification_report.pdf", "Attribution Verification Report", [("Verification Runs", [headers] + data[:50])])
    return _csv_response("verification_report.csv", headers, data)


@router.get("/reports/reliability")
def export_reliability_report(format: str = Query(default="pdf", pattern="^(csv|pdf)$")):
    report = VerificationService(get_container()).compute_and_save_reliability(persist=False)
    pred = report["prediction_reliability"]
    exp = report["explanation_reliability"]
    pm = pred.get("metrics") or {}
    cm = pred.get("calibration") or {}

    pred_rows = [
        ["Metric", "Value"],
        ["Prediction Reliability Status", str(pred.get("status"))],
        ["Accuracy", str(pm.get("accuracy", "N/A"))],
        ["Precision", str(pm.get("precision", "N/A"))],
        ["Recall", str(pm.get("recall", "N/A"))],
        ["F1-Score", str(pm.get("f1_score", "N/A"))],
        ["ROC-AUC", str(pm.get("roc_auc", "N/A"))],
        ["Brier Score", str(cm.get("brier_score", "N/A"))],
        ["Expected Calibration Error (ECE)", str(cm.get("expected_calibration_error", "N/A"))],
    ]
    exp_rows = [
        ["Metric", "Value"],
        ["Explanation Reliability Status", str(exp.get("status"))],
        ["Verification Runs", str(exp.get("total_verification_runs"))],
        ["Verified Rate", str(exp.get("verified_rate", "N/A"))],
        ["Mean Directional Consistency", str(exp.get("mean_directional_consistency", "N/A"))],
        ["Mean SHAP-LIME Overlap", str(exp.get("mean_shap_lime_overlap", "N/A"))],
        ["Mean Perturbation Stability", str(exp.get("mean_perturbation_stability", "N/A"))],
    ]
    if format == "csv":
        return _csv_response("reliability_report.csv", ["Section", "Metric", "Value"], [["Prediction", *r] for r in pred_rows[1:]] + [["Explanation", *r] for r in exp_rows[1:]])
    return _pdf_response(
        "reliability_report.pdf",
        "IDS Prediction & Explanation Reliability Report",
        [("Prediction Reliability", pred_rows), ("Explanation Reliability", exp_rows)],
    )

