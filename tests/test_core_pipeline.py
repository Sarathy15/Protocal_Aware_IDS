"""Comprehensive unit and integration tests for Protocol-Aware Explainable IDS."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import get_settings  # noqa: E402
from backend.explainability.explanation_comparison import compare_shap_and_lime  # noqa: E402
from backend.feature_engineering.feature_extractor import FeatureExtractor  # noqa: E402
from backend.ingestion.event_normalizer import normalize_event  # noqa: E402
from backend.ingestion.event_processor import EventProcessor  # noqa: E402
from backend.main import app  # noqa: E402
from backend.monitoring.event_reader import JsonLogTailer  # noqa: E402
from backend.verification.protocol_constraints import ProtocolConstraintEngine  # noqa: E402


def test_json_log_tailer_skips_malformed_lines() -> None:
    content = '\n'.join(
        [
            "#header comment",
            '{"ts":"2026-12-29T05:00:00Z","uid":"C1","id.orig_h":"10.0.0.1","id.resp_h":"8.8.8.8","proto":"udp"}',
            "{not valid json",
            '["not-an-object"]',
            '{"timestamp":"2026-12-29T05:00:01+0000","event_type":"alert","src_ip":"10.0.0.2","dest_ip":"1.1.1.1","proto":"tcp"}',
        ]
    )
    records, malformed = JsonLogTailer.parse_json_lines(content)
    assert len(records) == 2
    assert malformed == 2


def test_event_processor_deduplicates_zeek_events() -> None:
    proc = EventProcessor()
    rec = {
        "ts": "2026-12-29T05:00:00Z",
        "uid": "C999",
        "id.orig_h": "192.168.1.10",
        "id.orig_p": 55555,
        "id.resp_h": "93.184.216.34",
        "id.resp_p": 443,
        "proto": "tcp",
        "duration": 1.2,
        "orig_pkts": 6,
        "resp_pkts": 7,
        "orig_bytes": 512,
        "resp_bytes": 2048,
        "conn_state": "SF",
    }
    res = proc.process_batch("zeek", [rec, rec])
    assert res.accepted == 1
    assert res.duplicates_skipped == 1
    assert res.invalid_skipped == 0


def test_feature_mapping_distinguishes_and_flags_missing() -> None:
    settings = get_settings()
    extractor = FeatureExtractor(settings.resolve_path(settings.feature_mapping_path))
    raw_zeek = {
        "ts": "2026-12-29T05:00:00Z",
        "uid": "C42",
        "id.orig_h": "10.0.0.5",
        "id.orig_p": 51234,
        "id.resp_h": "1.1.1.1",
        "id.resp_p": 53,
        "proto": "udp",
        "service": "dns",
        "duration": 0.1,
        "orig_pkts": 2,
        "resp_pkts": 2,
        "orig_bytes": 120,
        "resp_bytes": 240,
        "conn_state": "SF",
    }
    ev = normalize_event("zeek", raw_zeek)
    mapped = extractor.extract_from_event(
        ev,
        required_features=["dur", "proto", "service", "state", "spkts", "dpkts", "sbytes", "dbytes", "sttl"],
        numeric_features=["dur", "spkts", "dpkts", "sbytes", "dbytes", "sttl"],
        categorical_features=["proto", "service", "state"],
    )
    assert not mapped.compatible
    assert "sttl" in mapped.missing_required_features
    assert "dur" in mapped.captured_features
    assert "rate" in mapped.derived_features


def test_protocol_constraints_reject_invalid_udp_and_dependencies() -> None:
    settings = get_settings()
    engine = ProtocolConstraintEngine(settings.resolve_path(settings.constraint_rules_path))
    bad = {
        "dur": 1.0,
        "proto": "udp",
        "spkts": 0,
        "dpkts": 1,
        "sbytes": 256,
        "dbytes": 64,
        "smean": 90000,
        "swin": 4096,
    }
    rep = engine.validate(bad, check_dependencies=True)
    assert not rep.accepted
    rule_ids = {v.rule_id for v in rep.violations}
    assert "PROTO_002" in rule_ids
    assert "DEP_007" in rule_ids
    assert "NUM_SMEAN_MAX" in rule_ids

    fixed, changed = engine.recalculate_dependencies(
        {"dur": 2.0, "proto": "tcp", "spkts": 4, "dpkts": 4, "sbytes": 400, "dbytes": 800, "rate": 0, "sload": 0, "dload": 0, "smean": 0, "dmean": 0}
    )
    assert "rate" in changed and "smean" in changed
    assert engine.validate(fixed, check_dependencies=True).accepted


def test_compare_shap_and_lime_metrics() -> None:
    shap_r = {
        "all_attributions": {"sbytes": 1.2, "dbytes": -0.8, "dur": 0.4, "rate": 0.1},
        "feature_ranking": ["sbytes", "dbytes", "dur", "rate"],
    }
    lime_r = {
        "all_attributions": {"sbytes": 0.3, "dbytes": -0.2, "dur": -0.1, "rate": 0.05},
        "feature_ranking": ["sbytes", "dbytes", "dur", "rate"],
    }
    cmp_r = compare_shap_and_lime(shap_r, lime_r, top_k=2)
    assert cmp_r["top_k_overlap"] == 1.0
    assert cmp_r["spearman_rank_correlation"] == 1.0


def test_fastapi_endpoints_end_to_end() -> None:
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["model_loaded"] is True

        samples_resp = client.get("/api/network/benchmark-samples?limit=5")
        assert samples_resp.status_code == 200
        rec = samples_resp.json()["samples"][0]["features"]

        pred = client.post("/api/detection/predict", json={"record": rec, "source": "pytest"})
        assert pred.status_code == 200
        assert pred.json()["compatible"] is True
        assert pred.json()["label"] in ("Normal", "Attack")

        shap_r = client.post("/api/explain/shap", json={"record": rec, "top_k": 8})
        assert shap_r.status_code == 200
        assert len(shap_r.json()["contributions"]) > 0

        ver = client.post(
            "/api/verification/run",
            json={"record": rec, "max_features": 3, "magnitudes": [0.2, 0.4], "lime_num_samples": 200},
        )
        assert ver.status_code == 200
        assert ver.json()["outcome"] in ("VERIFIED", "PARTIALLY VERIFIED", "UNVERIFIED")

        # Private IP guard check (must NOT call external network)
        ti = client.post("/api/threat-intelligence/ip", json={"ip": "192.168.1.50"})
        assert ti.status_code == 200
        assert ti.json()["is_private"] is True

        rel = client.get("/api/reliability/metrics")
        assert rel.status_code == 200
        assert "prediction_reliability" in rel.json()
        assert "explanation_reliability" in rel.json()

        pdf = client.get("/api/reports/reliability?format=pdf")
        assert pdf.status_code == 200
        assert pdf.headers["content-type"].startswith("application/pdf")

