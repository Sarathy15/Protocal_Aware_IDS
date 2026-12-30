"""Part 2 — Phases 9-14: SHAP-LIME Comparison, Zeek Compatibility, Constraint Engine Validation,
Attribution Verification Suite, and Configuration A/B/C Overhead Benchmark.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import get_settings  # noqa: E402
from backend.explainability.explanation_comparison import compare_shap_and_lime  # noqa: E402
from backend.explainability.lime_explainer import LimeExplainerService  # noqa: E402
from backend.explainability.shap_explainer import ShapExplainerService  # noqa: E402
from backend.feature_engineering.feature_extractor import FeatureExtractor  # noqa: E402
from backend.ingestion.event_normalizer import normalize_event  # noqa: E402
from backend.models.model_loader import ModelBundle  # noqa: E402
from backend.models.prediction import IDSPredictor  # noqa: E402
from backend.preprocessing.preprocessing import (  # noqa: E402
    FLOW_COMPATIBLE_CATEGORICAL,
    FLOW_COMPATIBLE_FEATURES,
    FLOW_COMPATIBLE_NUMERIC,
    clean_dataframe,
    get_transformed_feature_names,
)
from backend.verification.attribution_verification import AttributionVerificationEngine  # noqa: E402
from backend.verification.feature_modification import FeatureModificationEngine  # noqa: E402
from backend.verification.protocol_constraints import ProtocolConstraintEngine  # noqa: E402

CANDIDATE_DIR = PROJECT_ROOT / "backend" / "models_storage" / "candidate_v2"
DATA_DIR = PROJECT_ROOT / "data" / "datasets"
VER_DIR = PROJECT_ROOT / "results" / "verification_results"
XAI_DIR = PROJECT_ROOT / "results" / "explanation_results"
VER_DIR.mkdir(parents=True, exist_ok=True)
XAI_DIR.mkdir(parents=True, exist_ok=True)


def main() -> None:
    settings = get_settings()
    model = joblib.load(CANDIDATE_DIR / "xgboost_ids.joblib")
    prep = joblib.load(CANDIDATE_DIR / "preprocessor.joblib")
    bg = np.load(CANDIDATE_DIR / "background_sample.npy")
    transformed = get_transformed_feature_names(prep)

    bundle = ModelBundle(
        model=model,
        preprocessor=prep,
        metadata={
            "model_name": "XGBoost-IDS-FlowAware-v2",
            "model_version": "2.0.0",
            "required_features": FLOW_COMPATIBLE_FEATURES,
            "numeric_features": FLOW_COMPATIBLE_NUMERIC,
            "categorical_features": FLOW_COMPATIBLE_CATEGORICAL,
            "transformed_feature_names": transformed,
            "decision_threshold": 0.54,
        },
        model_path=str(CANDIDATE_DIR / "xgboost_ids.joblib"),
        preprocessor_path=str(CANDIDATE_DIR / "preprocessor.joblib"),
        metadata_path="candidate_v2",
    )

    predictor = IDSPredictor(bundle)
    shap_svc = ShapExplainerService(bundle)
    lime_svc = LimeExplainerService(bundle, background_transformed=bg, random_seed=42)
    constraints = ProtocolConstraintEngine(settings.resolve_path(settings.constraint_rules_path))
    modifier = FeatureModificationEngine(constraints, predictor, random_seed=42)
    verifier = AttributionVerificationEngine(
        shap_service=shap_svc,
        lime_service=lime_svc,
        modification_engine=modifier,
        directional_threshold=0.6,
        stability_threshold=0.7,
    )

    # Pick 12 diverse real UNSW-NB15 held-out records across Normal and Attack categories
    te = pd.read_csv(DATA_DIR / "UNSW_NB15_testing-set.csv")
    te.columns = [c.strip().lower() for c in te.columns]
    te_clean = clean_dataframe(
        te[FLOW_COMPATIBLE_FEATURES + ["label", "attack_cat"]],
        FLOW_COMPATIBLE_NUMERIC,
        FLOW_COMPATIBLE_CATEGORICAL,
        drop_duplicates=False,
    ).df

    rng = np.random.default_rng(42)
    selected = []
    # 4 Normal + 8 Attack across distinct categories
    for cat, n_pick in [
        ("Normal", 4), ("Generic", 2), ("Exploits", 2), ("Fuzzers", 2), ("DoS", 1), ("Reconnaissance", 1),
    ]:
        pool = te_clean[te_clean["attack_cat"] == cat]
        if len(pool) >= n_pick:
            chosen = pool.sample(n=n_pick, random_state=42)
            for _, row in chosen.iterrows():
                rec = {c: (float(row[c]) if c in FLOW_COMPATIBLE_NUMERIC else str(row[c])) for c in FLOW_COMPATIBLE_FEATURES}
                selected.append({"attack_cat": cat, "true_label": int(row["label"]), "record": rec})

    # Config A / B / C timing + verification metrics
    t_pred_list, t_xai_list, t_ver_list = [], [], []
    ver_records = []
    shap_lime_overlaps, shap_lime_rhos, dir_cons_list, stab_list = [], [], [], []
    outcomes = {"VERIFIED": 0, "PARTIALLY VERIFIED": 0, "UNVERIFIED": 0}

    for i, item in enumerate(selected):
        rec = item["record"]

        # Config A: XGBoost only
        t0 = time.perf_counter()
        pred = predictor.predict_one(rec)
        t_pred_list.append((time.perf_counter() - t0) * 1000.0)

        # Config B: + SHAP + LIME
        t1 = time.perf_counter()
        sh = shap_svc.explain_local(rec, top_k=12)
        li = lime_svc.explain_local(rec, num_features=12, num_samples=400)
        cmp_r = compare_shap_and_lime(sh, li, top_k=5)
        t_xai_list.append((time.perf_counter() - t1) * 1000.0)

        # Config C: + Protocol-aware Verification
        t2 = time.perf_counter()
        vr = verifier.verify_record(rec, max_features=4, magnitudes=(0.15, 0.30, 0.50), lime_num_samples=400)
        t_ver_list.append((time.perf_counter() - t2) * 1000.0)

        m = vr["summary_metrics"]
        outcomes[vr["outcome"]] = outcomes.get(vr["outcome"], 0) + 1
        shap_lime_overlaps.append(cmp_r["top_k_overlap"])
        if cmp_r["spearman_rank_correlation"] is not None:
            shap_lime_rhos.append(cmp_r["spearman_rank_correlation"])
        if m["directional_consistency"] is not None:
            dir_cons_list.append(m["directional_consistency"])
        if m["perturbation_stability"] is not None:
            stab_list.append(m["perturbation_stability"])

        ver_records.append({
            "index": i + 1,
            "attack_cat": item["attack_cat"],
            "true_label": item["true_label"],
            "predicted_label": pred.label,
            "attack_prob": round(pred.attack_probability, 4),
            "outcome": vr["outcome"],
            "valid_rate": m["constraint_valid_rate"],
            "directional_consistency": m["directional_consistency"],
            "ranking_agreement_spearman": m["ranking_agreement_spearman"],
            "shap_lime_top_k_overlap": cmp_r["top_k_overlap"],
            "shap_lime_spearman": cmp_r["spearman_rank_correlation"],
            "perturbation_stability": m["perturbation_stability"],
            "top_shap_features": sh["feature_ranking"][:4],
            "top_lime_features": li["feature_ranking"][:4],
        })

    # Zeek compatibility test on 3 realistic Zeek conn.log records
    extractor = FeatureExtractor(settings.resolve_path(settings.feature_mapping_path))
    zeek_samples = [
        {"ts": "2026-12-29T05:00:00Z", "uid": "Czeek1", "id.orig_h": "10.0.0.5", "id.orig_p": 52100, "id.resp_h": "93.184.216.34", "id.resp_p": 443, "proto": "tcp", "service": "ssl", "duration": 1.25, "orig_pkts": 8, "resp_pkts": 10, "orig_bytes": 1200, "resp_bytes": 4800, "conn_state": "SF"},
        {"ts": "2026-12-29T05:00:01Z", "uid": "Czeek2", "id.orig_h": "10.0.0.5", "id.orig_p": 49123, "id.resp_h": "8.8.8.8", "id.resp_p": 53, "proto": "udp", "service": "dns", "duration": 0.04, "orig_pkts": 1, "resp_pkts": 1, "orig_bytes": 68, "resp_bytes": 112, "conn_state": "SF"},
        {"ts": "2026-12-29T05:00:02Z", "uid": "Czeek3", "id.orig_h": "10.0.0.8", "id.orig_p": 60111, "id.resp_h": "10.0.0.2", "id.resp_p": 22, "proto": "tcp", "duration": 0.0, "orig_pkts": 1, "resp_pkts": 0, "orig_bytes": 0, "resp_bytes": 0, "conn_state": "S0"},
    ]
    zeek_compat_results = []
    for raw in zeek_samples:
        ev = normalize_event("zeek", raw)
        mapped_13 = extractor.extract_from_event(
            ev,
            required_features=FLOW_COMPATIBLE_FEATURES,
            numeric_features=FLOW_COMPATIBLE_NUMERIC,
            categorical_features=FLOW_COMPATIBLE_CATEGORICAL,
        )
        mapped_full = extractor.extract_from_event(
            ev,
            required_features=FLOW_COMPATIBLE_FEATURES + ["sttl", "dttl", "swin", "dwin", "tcprtt"],
            numeric_features=FLOW_COMPATIBLE_NUMERIC + ["sttl", "dttl", "swin", "dwin", "tcprtt"],
            categorical_features=FLOW_COMPATIBLE_CATEGORICAL,
        )
        pred_13 = predictor.predict_one(mapped_13.model_ready_features).to_dict() if mapped_13.compatible else None
        zeek_compat_results.append({
            "uid": raw["uid"],
            "proto": raw["proto"],
            "compatible_with_flow13": mapped_13.compatible,
            "flow13_prediction": pred_13["label"] if pred_13 else None,
            "flow13_attack_prob": pred_13["attack_probability"] if pred_13 else None,
            "compatible_with_full_unsw": mapped_full.compatible,
            "full_unsw_missing": mapped_full.missing_required_features,
            "mapping_warnings": mapped_13.mapping_warnings,
        })

    # Constraint check on 200 real UNSW-NB15 rows to verify false-rejection rate of our rules!
    real_accepted = 0
    viol_counts: dict[str, int] = {}
    for _, row in te_clean.head(200).iterrows():
        rec = {c: (float(row[c]) if c in FLOW_COMPATIBLE_NUMERIC else str(row[c])) for c in FLOW_COMPATIBLE_FEATURES}
        rep = constraints.validate(rec, check_dependencies=True)
        if rep.accepted:
            real_accepted += 1
        else:
            for v in rep.violations:
                viol_counts[v.rule_id] = viol_counts.get(v.rule_id, 0) + 1

    output = {
        "configuration_overhead_ms": {
            "config_a_xgboost_only_mean_ms": round(float(np.mean(t_pred_list)), 3),
            "config_b_xgboost_shap_lime_mean_ms": round(float(np.mean(t_xai_list)), 2),
            "config_c_full_verification_mean_ms": round(float(np.mean(t_ver_list)), 2),
        },
        "verification_suite_summary": {
            "records_tested": len(ver_records),
            "outcomes": outcomes,
            "mean_shap_lime_top_k_overlap": round(float(np.mean(shap_lime_overlaps)), 4),
            "mean_shap_lime_spearman": round(float(np.mean(shap_lime_rhos)), 4) if shap_lime_rhos else None,
            "mean_directional_consistency": round(float(np.mean(dir_cons_list)), 4) if dir_cons_list else None,
            "mean_perturbation_stability": round(float(np.mean(stab_list)), 4) if stab_list else None,
        },
        "per_record_results": ver_records,
        "zeek_compatibility_tests": zeek_compat_results,
        "constraint_validation_on_200_real_unsw_rows": {
            "accepted": real_accepted,
            "rejected": 200 - real_accepted,
            "acceptance_rate_pct": round(real_accepted / 200.0 * 100, 2),
            "violation_counts_by_rule": viol_counts,
        },
    }

    with (VER_DIR / "part2_verification_and_compat.json").open("w", encoding="utf-8") as fh:
        json.dump(output, fh, indent=2)

    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()

