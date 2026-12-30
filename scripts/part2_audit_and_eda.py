"""Part 2 — Phases 1-5: Complete Dataset Exploration, Data Quality, Feature Verification & Baseline Audit.

Reads the real UNSW-NB15 CSV files without modifying any model artifacts.
Generates quantitative JSON reports and publication-quality matplotlib/seaborn plots
under `results/dataset_analysis/`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.preprocessing.preprocessing import (  # noqa: E402
    FLOW_COMPATIBLE_CATEGORICAL,
    FLOW_COMPATIBLE_FEATURES,
    FLOW_COMPATIBLE_NUMERIC,
    clean_dataframe,
)

DATA_DIR = PROJECT_ROOT / "data" / "datasets"
STORAGE_DIR = PROJECT_ROOT / "backend" / "models_storage"
OUT_DIR = PROJECT_ROOT / "results" / "dataset_analysis"
OUT_DIR.mkdir(parents=True, exist_ok=True)

sns.set_theme(style="darkgrid")


def run_eda_and_audit() -> dict:
    train_path = DATA_DIR / "UNSW_NB15_training-set.csv"
    test_path = DATA_DIR / "UNSW_NB15_testing-set.csv"
    tr = pd.read_csv(train_path)
    te = pd.read_csv(test_path)
    tr.columns = [c.strip().lower() for c in tr.columns]
    te.columns = [c.strip().lower() for c in te.columns]

    # 1. Dataset structure & quality
    num_cols_all = tr.select_dtypes(include=[np.number]).columns.tolist()
    inf_counts_tr = {c: int(np.isinf(tr[c]).sum()) for c in num_cols_all if np.isinf(tr[c]).sum() > 0}
    inf_counts_te = {c: int(np.isinf(te[c]).sum()) for c in num_cols_all if np.isinf(te[c]).sum() > 0}
    missing_tr = {c: int(v) for c, v in tr.isna().sum().items() if v > 0}
    missing_te = {c: int(v) for c, v in te.isna().sum().items() if v > 0}
    constant_cols = [c for c in tr.columns if tr[c].nunique(dropna=False) <= 1]

    # Full-row duplicates (excluding id)
    feat_cols_all = [c for c in tr.columns if c not in ("id", "label", "attack_cat")]
    full_dup_tr = int(tr.duplicated(subset=feat_cols_all).sum())
    full_dup_te = int(te.duplicated(subset=feat_cols_all).sum())

    # 13-feature duplicate & cross-split overlap analysis
    tr_13 = tr[FLOW_COMPATIBLE_FEATURES].copy()
    te_13 = te[FLOW_COMPATIBLE_FEATURES].copy()
    for c in FLOW_COMPATIBLE_CATEGORICAL:
        tr_13[c] = tr_13[c].fillna("-").astype(str).str.strip()
        te_13[c] = te_13[c].fillna("-").astype(str).str.strip()
    tr_13_dup_mask = tr_13.duplicated(keep="first")
    tr_13_dup_count = int(tr_13_dup_mask.sum())
    tr_13_label_conflicts = int(
        tr.assign(**{c: tr_13[c] for c in FLOW_COMPATIBLE_CATEGORICAL})
        .groupby(FLOW_COMPATIBLE_FEATURES, dropna=False)["label"]
        .nunique()
        .gt(1)
        .sum()
    )
    # Exact 13-feature key overlap between official train and test
    tr_keys = set(map(tuple, tr_13.itertuples(index=False, name=None)))
    te_keys = list(map(tuple, te_13.itertuples(index=False, name=None)))
    te_in_tr_rows = sum(1 for k in te_keys if k in tr_keys)
    te_unique_in_tr = len(set(te_keys) & tr_keys)

    # 2. Class & attack category distributions
    tr_label_counts = {str(k): int(v) for k, v in tr["label"].value_counts().sort_index().items()}
    te_label_counts = {str(k): int(v) for k, v in te["label"].value_counts().sort_index().items()}
    tr_attack_cats = {str(k): int(v) for k, v in tr["attack_cat"].value_counts().items()}
    te_attack_cats = {str(k): int(v) for k, v in te["attack_cat"].value_counts().items()}

    # 3. Verify derived-feature formulas against ACTUAL UNSW-NB15 values
    formula_checks = {}
    pos_dur = tr[tr["dur"] > 0]
    expected_rate_m1 = (pos_dur["spkts"] + pos_dur["dpkts"] - 1).clip(lower=0) / pos_dur["dur"]
    expected_rate_n = (pos_dur["spkts"] + pos_dur["dpkts"]) / pos_dur["dur"]
    rel_err_m1 = np.abs(pos_dur["rate"] - expected_rate_m1) / (pos_dur["rate"].abs() + 1e-9)
    rel_err_n = np.abs(pos_dur["rate"] - expected_rate_n) / (pos_dur["rate"].abs() + 1e-9)
    formula_checks["rate_using_(spkts+dpkts-1)/dur"] = {
        "median_rel_error": round(float(rel_err_m1.median()), 6),
        "pct_within_5pct": round(float((rel_err_m1 <= 0.05).mean() * 100), 2),
    }
    formula_checks["rate_using_(spkts+dpkts)/dur"] = {
        "median_rel_error": round(float(rel_err_n.median()), 6),
        "pct_within_5pct": round(float((rel_err_n <= 0.05).mean() * 100), 2),
    }

    expected_sload_8 = (pos_dur["sbytes"] * 8.0) / pos_dur["dur"]
    rel_sload = np.abs(pos_dur["sload"] - expected_sload_8) / (pos_dur["sload"].abs() + 1e-9)
    formula_checks["sload_using_8*sbytes/dur"] = {
        "median_rel_error": round(float(rel_sload.median()), 6),
        "pct_within_5pct": round(float((rel_sload <= 0.05).mean() * 100), 2),
    }

    expected_dload_8 = (pos_dur["dbytes"] * 8.0) / pos_dur["dur"]
    pos_dload = pos_dur[pos_dur["dload"] > 0]
    rel_dload = np.abs(pos_dload["dload"] - (pos_dload["dbytes"] * 8.0 / pos_dload["dur"])) / (pos_dload["dload"].abs() + 1e-9)
    formula_checks["dload_using_8*dbytes/dur"] = {
        "median_rel_error": round(float(rel_dload.median()), 6),
        "pct_within_5pct": round(float((rel_dload <= 0.05).mean() * 100), 2),
    }

    # Note: UNSW-NB15 smean/dmean are rounded integers
    pos_sp = tr[tr["spkts"] > 0]
    diff_smean = np.abs(pos_sp["smean"] - (pos_sp["sbytes"] / pos_sp["spkts"]))
    formula_checks["smean_vs_sbytes/spkts"] = {
        "median_abs_diff": round(float(diff_smean.median()), 4),
        "pct_within_1_byte": round(float((diff_smean <= 1.0).mean() * 100), 2),
    }
    pos_dp = tr[tr["dpkts"] > 0]
    diff_dmean = np.abs(pos_dp["dmean"] - (pos_dp["dbytes"] / pos_dp["dpkts"]))
    formula_checks["dmean_vs_dbytes/dpkts"] = {
        "median_abs_diff": round(float(diff_dmean.median()), 4),
        "pct_within_1_byte": round(float((diff_dmean <= 1.0).mean() * 100), 2),
    }

    # 4. Statistical summary of the 13 selected features
    stats_13 = {}
    for col in FLOW_COMPATIBLE_NUMERIC:
        s = tr[col]
        stats_13[col] = {
            "mean": round(float(s.mean()), 4),
            "median": round(float(s.median()), 4),
            "std": round(float(s.std()), 4),
            "min": round(float(s.min()), 4),
            "max": round(float(s.max()), 4),
            "q99": round(float(s.quantile(0.99)), 4),
            "zero_pct": round(float((s == 0).mean() * 100), 2),
        }
    cat_card = {
        c: {
            "train_nunique": int(tr[c].nunique()),
            "test_nunique": int(te[c].nunique()),
            "test_unseen_in_train": sorted(set(te[c].astype(str).str.lower()) - set(tr[c].astype(str).str.lower())),
            "top_5_train": {str(k): int(v) for k, v in tr[c].value_counts().head(5).items()},
        }
        for c in FLOW_COMPATIBLE_CATEGORICAL
    }

    # 5. Reproduce existing baseline metrics & compute per-attack-category recall + FPR/FNR
    model = joblib.load(STORAGE_DIR / "xgboost_ids.joblib")
    prep = joblib.load(STORAGE_DIR / "preprocessor.joblib")
    clean_te = clean_dataframe(te[FLOW_COMPATIBLE_FEATURES + ["label", "attack_cat"]], FLOW_COMPATIBLE_NUMERIC, FLOW_COMPATIBLE_CATEGORICAL, drop_duplicates=False).df
    X_te = prep.transform(clean_te[FLOW_COMPATIBLE_FEATURES])
    y_te = clean_te["label"].astype(int).to_numpy()
    p_te = model.predict_proba(X_te)[:, 1]
    pred_te = (p_te >= 0.5).astype(int)

    tn = int(((y_te == 0) & (pred_te == 0)).sum())
    fp = int(((y_te == 0) & (pred_te == 1)).sum())
    fn = int(((y_te == 1) & (pred_te == 0)).sum())
    tp = int(((y_te == 1) & (pred_te == 1)).sum())

    cat_perf = {}
    for cat in sorted(clean_te["attack_cat"].unique()):
        m = (clean_te["attack_cat"] == cat).to_numpy()
        total = int(m.sum())
        flagged = int(pred_te[m].sum())
        if cat.lower() == "normal":
            cat_perf[cat] = {"count": total, "correctly_normal": total - flagged, "false_positives": flagged, "fpr": round(flagged / max(total, 1), 4)}
        else:
            cat_perf[cat] = {"count": total, "detected": flagged, "missed": total - flagged, "recall": round(flagged / max(total, 1), 4)}

    # Overlap vs non-overlap test performance (crucial leakage check!)
    overlap_mask = np.array([k in tr_keys for k in te_keys])
    non_overlap_mask = ~overlap_mask

    def _subset_metrics(mask: np.ndarray) -> dict:
        yt, pt = y_te[mask], pred_te[mask]
        tn_s = int(((yt == 0) & (pt == 0)).sum())
        fp_s = int(((yt == 0) & (pt == 1)).sum())
        fn_s = int(((yt == 1) & (pt == 0)).sum())
        tp_s = int(((yt == 1) & (pt == 1)).sum())
        return {
            "count": int(mask.sum()),
            "accuracy": round((tp_s + tn_s) / max(len(yt), 1), 4),
            "fpr": round(fp_s / max(fp_s + tn_s, 1), 4),
            "recall": round(tp_s / max(tp_s + fn_s, 1), 4),
            "tn": tn_s, "fp": fp_s, "fn": fn_s, "tp": tp_s,
        }

    # Check substring safety in LIME term mapping
    collisions = []
    for a in FLOW_COMPATIBLE_FEATURES:
        for b in FLOW_COMPATIBLE_FEATURES:
            if a != b and a in b:
                collisions.append((a, b))

    # 6. Generate Visualizations
    # Plot 1: Class & Attack Category Distribution
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    cat_df = pd.DataFrame({
        "Train": tr["attack_cat"].value_counts(),
        "Test": te["attack_cat"].value_counts(),
    }).fillna(0).sort_values("Train", ascending=True)
    cat_df.plot(kind="barh", ax=axes[0], color=["#22d3ee", "#f59e0b"])
    axes[0].set_title("UNSW-NB15 Attack Category Distribution")
    axes[0].set_xlabel("Record Count")

    dedup_tr = clean_dataframe(tr[FLOW_COMPATIBLE_FEATURES + ["label"]], FLOW_COMPATIBLE_NUMERIC, FLOW_COMPATIBLE_CATEGORICAL, drop_duplicates=True).df
    comp_df = pd.DataFrame({
        "Original Train": [tr_label_counts["0"], tr_label_counts["1"]],
        "Dedup 13-feat Train": [int((dedup_tr["label"] == 0).sum()), int((dedup_tr["label"] == 1).sum())],
        "Official Test": [te_label_counts["0"], te_label_counts["1"]],
    }, index=["Normal (0)", "Attack (1)"])
    comp_df.plot(kind="bar", ax=axes[1], color=["#38bdf8", "#10b981", "#f43f5e"])
    axes[1].set_title("Class Shift Caused by 13-Feature Deduplication")
    axes[1].set_ylabel("Record Count")
    axes[1].tick_params(axis="x", rotation=0)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "class_and_attack_distribution.png", dpi=140)
    plt.close(fig)

    # Plot 2: Correlation Heatmap (10 numeric features)
    fig, ax = plt.subplots(figsize=(10, 8))
    corr = tr[FLOW_COMPATIBLE_NUMERIC].corr(method="spearman")
    sns.heatmap(corr, annot=True, fmt=".2f", cmap="coolwarm", center=0, ax=ax)
    ax.set_title("Spearman Correlation Heatmap (10 Flow-Compatible Numeric Features)")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "correlation_heatmap.png", dpi=140)
    plt.close(fig)

    # Plot 3: Baseline per-category detection rate
    fig, ax = plt.subplots(figsize=(10, 5))
    atk_cats = {k: v["recall"] for k, v in cat_perf.items() if "recall" in v}
    pd.Series(atk_cats).sort_values().plot(kind="barh", color="#10b981", ax=ax)
    ax.set_xlim(0, 1.05)
    ax.set_title("Baseline v1.0.0 Recall by Attack Category (UNSW-NB15 Test)")
    ax.set_xlabel("Recall (Detection Rate)")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "baseline_category_recall.png", dpi=140)
    plt.close(fig)

    # Check SHAP additivity on 20 random samples
    import shap
    explainer = shap.TreeExplainer(model)
    sample_X = X_te[:50]
    sv = explainer.shap_values(sample_X)
    ev = float(np.asarray(explainer.expected_value).ravel()[-1])
    raw_margin = model.predict(sample_X, output_margin=True)
    reconstructed = ev + sv.sum(axis=1)
    max_additivity_err = float(np.max(np.abs(raw_margin - reconstructed)))

    # Print summary JSON
    report = {
        "dataset_files": {
            "train_shape": list(tr.shape),
            "test_shape": list(te.shape),
            "all_columns": list(tr.columns),
        },
        "data_quality": {
            "missing_train": missing_tr,
            "missing_test": missing_te,
            "inf_train": inf_counts_tr,
            "inf_test": inf_counts_te,
            "constant_columns": constant_cols,
            "full_row_duplicates_train": full_dup_tr,
            "full_row_duplicates_test": full_dup_te,
            "flow13_duplicates_train": tr_13_dup_count,
            "flow13_label_conflicts_train": tr_13_label_conflicts,
            "test_rows_overlapping_train_on_13_feats": int(te_in_tr_rows),
            "test_unique_keys_overlapping_train": int(te_unique_in_tr),
        },
        "class_distribution": {
            "train_original": tr_label_counts,
            "train_original_attack_pct": round(tr_label_counts["1"] / len(tr) * 100, 2),
            "train_dedup_13feat": {
                "0": int((dedup_tr["label"] == 0).sum()),
                "1": int((dedup_tr["label"] == 1).sum()),
                "attack_pct": round(float((dedup_tr["label"] == 1).mean() * 100), 2),
            },
            "test_official": te_label_counts,
            "test_official_attack_pct": round(te_label_counts["1"] / len(te) * 100, 2),
            "train_attack_categories": tr_attack_cats,
            "test_attack_categories": te_attack_cats,
        },
        "numeric_stats_13feat": stats_13,
        "categorical_cardinality": cat_card,
        "derived_formula_verification": formula_checks,
        "baseline_v1_reproduction": {
            "tn": tn, "fp": fp, "fn": fn, "tp": tp,
            "fpr": round(fp / max(fp + tn, 1), 6),
            "fnr": round(fn / max(fn + tp, 1), 6),
            "per_category_performance": cat_perf,
            "overlap_subset_metrics": _subset_metrics(overlap_mask),
            "non_overlap_subset_metrics": _subset_metrics(non_overlap_mask),
        },
        "shap_additivity_check": {
            "samples_checked": 50,
            "max_abs_margin_error": max_additivity_err,
            "passed_1e_4": bool(max_additivity_err < 1e-4),
        },
        "lime_substring_collisions": collisions,
    }

    with (OUT_DIR / "part2_audit_report.json").open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    run_eda_and_audit()

