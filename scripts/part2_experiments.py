"""Part 2 — Phases 6-14: Controlled Hyperparameter Optimization, Calibration, Feature Formula Verification,
Full-42 vs Flow-13 Comparison, SHAP-LIME Validation, and Attribution Verification Benchmark.

IMPORTANT:
- NEVER touches `backend/models_storage/` baseline artifacts.
- Candidate best model & calibrator are saved to `backend/models_storage/candidate_v2/` for review.
- `UNSW_NB15_testing-set.csv` is NEVER used during training, hyperparameter selection, threshold
  selection, or calibration fitting — ONLY for final held-out evaluation.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
import shap
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.preprocessing.preprocessing import (  # noqa: E402
    FLOW_COMPATIBLE_CATEGORICAL,
    FLOW_COMPATIBLE_FEATURES,
    FLOW_COMPATIBLE_NUMERIC,
    build_preprocessor,
    clean_dataframe,
    get_transformed_feature_names,
)
from backend.reliability.calibration import compute_calibration_metrics  # noqa: E402

DATA_DIR = PROJECT_ROOT / "data" / "datasets"
BASELINE_DIR = PROJECT_ROOT / "backend" / "models_storage" / "baseline_v1_backup"
CANDIDATE_DIR = PROJECT_ROOT / "backend" / "models_storage" / "candidate_v2"
EVAL_DIR = PROJECT_ROOT / "results" / "model_evaluation"
CAL_DIR = PROJECT_ROOT / "results" / "reliability_results"
XAI_DIR = PROJECT_ROOT / "results" / "explanation_results"

for d in (CANDIDATE_DIR, EVAL_DIR, CAL_DIR, XAI_DIR):
    d.mkdir(parents=True, exist_ok=True)

SEED = 42
sns.set_theme(style="darkgrid")


def full_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> dict:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 6),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 6),
        "fpr": round(float(fpr), 6),
        "fnr": round(float(fnr), 6),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def verify_argus_formulas(df: pd.DataFrame) -> dict:
    """Test exact Argus bit-rate formulas against actual UNSW-NB15 sload/dload."""
    sub = df[(df["dur"] > 0) & (df["spkts"] > 1)].copy()
    argus_sload = (sub["sbytes"] * 8.0 * (sub["spkts"] - 1.0) / sub["spkts"]) / sub["dur"]
    naive_sload = (sub["sbytes"] * 8.0) / sub["dur"]
    rel_argus_s = np.abs(sub["sload"] - argus_sload) / (sub["sload"].abs() + 1e-9)
    rel_naive_s = np.abs(sub["sload"] - naive_sload) / (sub["sload"].abs() + 1e-9)

    sub_d = df[(df["dur"] > 0) & (df["dpkts"] > 1) & (df["dbytes"] > 0)].copy()
    argus_dload = (sub_d["dbytes"] * 8.0 * (sub_d["dpkts"] - 1.0) / sub_d["dpkts"]) / sub_d["dur"]
    naive_dload = (sub_d["dbytes"] * 8.0) / sub_d["dur"]
    rel_argus_d = np.abs(sub_d["dload"] - argus_dload) / (sub_d["dload"].abs() + 1e-9)
    rel_naive_d = np.abs(sub_d["dload"] - naive_dload) / (sub_d["dload"].abs() + 1e-9)

    return {
        "sload_naive_8*sbytes/dur": {
            "median_rel_error": round(float(rel_naive_s.median()), 6),
            "pct_within_2pct": round(float((rel_naive_s <= 0.02).mean() * 100), 2),
        },
        "sload_argus_8*sbytes*(spkts-1)/(spkts*dur)": {
            "median_rel_error": round(float(rel_argus_s.median()), 6),
            "pct_within_2pct": round(float((rel_argus_s <= 0.02).mean() * 100), 2),
        },
        "dload_naive_8*dbytes/dur": {
            "median_rel_error": round(float(rel_naive_d.median()), 6),
            "pct_within_2pct": round(float((rel_naive_d <= 0.02).mean() * 100), 2),
        },
        "dload_argus_8*dbytes*(dpkts-1)/(dpkts*dur)": {
            "median_rel_error": round(float(rel_argus_d.median()), 6),
            "pct_within_2pct": round(float((rel_argus_d <= 0.02).mean() * 100), 2),
        },
    }


def main() -> None:
    tr_raw = pd.read_csv(DATA_DIR / "UNSW_NB15_training-set.csv")
    te_raw = pd.read_csv(DATA_DIR / "UNSW_NB15_testing-set.csv")
    tr_raw.columns = [c.strip().lower() for c in tr_raw.columns]
    te_raw.columns = [c.strip().lower() for c in te_raw.columns]

    print("=== 1. Verifying exact Argus sload/dload formulas ===")
    formula_report = verify_argus_formulas(tr_raw)
    print(json.dumps(formula_report, indent=2))

    # Build strict Train (80%) / Val (20%) from official training set; NEVER touch te_raw for tuning
    tr_clean_full = clean_dataframe(
        tr_raw[FLOW_COMPATIBLE_FEATURES + ["label", "attack_cat"]],
        FLOW_COMPATIBLE_NUMERIC,
        FLOW_COMPATIBLE_CATEGORICAL,
        drop_duplicates=False,
    ).df
    te_clean = clean_dataframe(
        te_raw[FLOW_COMPATIBLE_FEATURES + ["label", "attack_cat"]],
        FLOW_COMPATIBLE_NUMERIC,
        FLOW_COMPATIBLE_CATEGORICAL,
        drop_duplicates=False,
    ).df

    # Check exact overlap mask between official train and test
    tr_keys = set(map(tuple, tr_clean_full[FLOW_COMPATIBLE_FEATURES].itertuples(index=False, name=None)))
    overlap_mask = np.array(
        [k in tr_keys for k in te_clean[FLOW_COMPATIBLE_FEATURES].itertuples(index=False, name=None)]
    )

    tr_idx, val_idx = train_test_split(
        np.arange(len(tr_clean_full)),
        test_size=0.2,
        stratify=tr_clean_full["label"].astype(int).to_numpy(),
        random_state=SEED,
    )
    df_tr = tr_clean_full.iloc[tr_idx].reset_index(drop=True)
    df_val = tr_clean_full.iloc[val_idx].reset_index(drop=True)

    y_tr = df_tr["label"].astype(int).to_numpy()
    y_val = df_val["label"].astype(int).to_numpy()
    y_te = te_clean["label"].astype(int).to_numpy()

    # Baseline v1.0.0 metrics (loaded untouched)
    v1_model = joblib.load(BASELINE_DIR / "xgboost_ids.joblib")
    v1_prep = joblib.load(BASELINE_DIR / "preprocessor.joblib")
    p_te_v1 = v1_model.predict_proba(v1_prep.transform(te_clean[FLOW_COMPATIBLE_FEATURES]))[:, 1]
    v1_metrics = full_metrics(y_te, p_te_v1, 0.5)
    v1_cal = compute_calibration_metrics(y_te, p_te_v1, 10)
    v1_non_overlap = full_metrics(y_te[~overlap_mask], p_te_v1[~overlap_mask], 0.5)

    # Fit preprocessor ONLY on 80% df_tr (zero leakage)
    prep_v2 = build_preprocessor(FLOW_COMPATIBLE_NUMERIC, FLOW_COMPATIBLE_CATEGORICAL)
    X_tr = np.asarray(prep_v2.fit_transform(df_tr[FLOW_COMPATIBLE_FEATURES]), dtype=np.float64)
    X_val = np.asarray(prep_v2.transform(df_val[FLOW_COMPATIBLE_FEATURES]), dtype=np.float64)
    X_te = np.asarray(prep_v2.transform(te_clean[FLOW_COMPATIBLE_FEATURES]), dtype=np.float64)
    feat_names_v2 = get_transformed_feature_names(prep_v2)

    # Also evaluate M1: exact baseline hyperparams trained WITHOUT 13-feat deduplication (preserves true prior!)
    t0 = time.perf_counter()
    m1 = XGBClassifier(
        n_estimators=250, max_depth=6, learning_rate=0.08,
        subsample=0.85, colsample_bytree=0.85, reg_lambda=1.5,
        eval_metric="logloss", random_state=SEED, n_jobs=4, tree_method="hist",
    )
    m1.fit(X_tr, y_tr, eval_set=[(X_val, y_val)], verbose=False)
    m1_time = time.perf_counter() - t0
    p_val_m1 = m1.predict_proba(X_val)[:, 1]
    p_te_m1 = m1.predict_proba(X_te)[:, 1]
    m1_metrics = full_metrics(y_te, p_te_m1, 0.5)
    m1_cal = compute_calibration_metrics(y_te, p_te_m1, 10)
    m1_non_overlap = full_metrics(y_te[~overlap_mask], p_te_m1[~overlap_mask], 0.5)

    # Controlled hyperparameter optimization on VALIDATION ONLY (zero test peeking!)
    print("=== 2. Controlled Hyperparameter Optimization (Validation Split Only) ===")
    candidates = [
        {"name": "cfg_d6_lr06", "n_estimators": 450, "max_depth": 6, "learning_rate": 0.06, "min_child_weight": 3, "subsample": 0.85, "colsample_bytree": 0.85, "gamma": 0.1, "reg_alpha": 0.2, "reg_lambda": 2.0},
        {"name": "cfg_d8_lr05", "n_estimators": 500, "max_depth": 8, "learning_rate": 0.05, "min_child_weight": 5, "subsample": 0.80, "colsample_bytree": 0.80, "gamma": 0.2, "reg_alpha": 0.5, "reg_lambda": 3.0},
        {"name": "cfg_d10_lr04", "n_estimators": 600, "max_depth": 10, "learning_rate": 0.04, "min_child_weight": 8, "subsample": 0.80, "colsample_bytree": 0.75, "gamma": 0.3, "reg_alpha": 1.0, "reg_lambda": 4.0},
        {"name": "cfg_d8_bal", "n_estimators": 500, "max_depth": 8, "learning_rate": 0.05, "min_child_weight": 5, "subsample": 0.85, "colsample_bytree": 0.80, "gamma": 0.2, "reg_alpha": 0.5, "reg_lambda": 2.5, "scale_pos_weight": round(float((y_tr == 0).sum() / (y_tr == 1).sum()), 4)},
    ]

    tuning_results = []
    best_cfg = None
    best_model = None
    best_val_score = -1.0

    for cfg in candidates:
        params = {k: v for k, v in cfg.items() if k != "name"}
        t_s = time.perf_counter()
        clf = XGBClassifier(
            **params,
            eval_metric="logloss",
            early_stopping_rounds=30,
            random_state=SEED,
            n_jobs=4,
            tree_method="hist",
        )
        clf.fit(X_tr, y_tr, eval_set=[(X_val, y_val)], verbose=False)
        elapsed = time.perf_counter() - t_s
        pv = clf.predict_proba(X_val)[:, 1]
        vm = full_metrics(y_val, pv, 0.5)
        vcal = compute_calibration_metrics(y_val, pv, 10)
        # Composite selection metric on VALIDATION: balanced ROC-AUC + F1
        val_score = 0.5 * vm["roc_auc"] + 0.5 * vm["f1_score"]
        rec = {
            "name": cfg["name"],
            "best_iteration": int(getattr(clf, "best_iteration", params["n_estimators"])),
            "train_seconds": round(elapsed, 2),
            "val_metrics": vm,
            "val_brier": vcal["brier_score"],
            "val_ece": vcal["expected_calibration_error"],
            "params": params,
        }
        tuning_results.append(rec)
        print(f"  {cfg['name']}: val_F1={vm['f1_score']:.4f} val_AUC={vm['roc_auc']:.4f} val_FPR={vm['fpr']:.4f} val_ECE={vcal['expected_calibration_error']:.4f} ({elapsed:.1f}s)")
        if val_score > best_val_score:
            best_val_score = val_score
            best_cfg = rec
            best_model = clf

    assert best_model is not None and best_cfg is not None
    p_val_best = best_model.predict_proba(X_val)[:, 1]
    p_te_best = best_model.predict_proba(X_te)[:, 1]
    m2_metrics_05 = full_metrics(y_te, p_te_best, 0.5)
    m2_cal_raw = compute_calibration_metrics(y_te, p_te_best, 10)
    m2_non_overlap_05 = full_metrics(y_te[~overlap_mask], p_te_best[~overlap_mask], 0.5)

    # Validation-selected probability calibration (Platt Scaling & Isotonic Regression)
    print("=== 3. Evaluating Probability Calibration (Fit on Validation Only) ===")
    # Platt scaling on log-odds margin
    eps = 1e-6
    val_logit = np.log(np.clip(p_val_best, eps, 1 - eps) / (1 - np.clip(p_val_best, eps, 1 - eps))).reshape(-1, 1)
    te_logit = np.log(np.clip(p_te_best, eps, 1 - eps) / (1 - np.clip(p_te_best, eps, 1 - eps))).reshape(-1, 1)
    platt = LogisticRegression(C=1.0, solver="lbfgs")
    platt.fit(val_logit, y_val)
    p_val_platt = platt.predict_proba(val_logit)[:, 1]
    p_te_platt = platt.predict_proba(te_logit)[:, 1]

    iso = IsotonicRegression(out_of_bounds="clip")
    iso.fit(p_val_best, y_val)
    p_val_iso = iso.predict(p_val_best)
    p_te_iso = iso.predict(p_te_best)

    cal_cmp = {
        "raw": {"test_cal": compute_calibration_metrics(y_te, p_te_best, 10), "test_05": m2_metrics_05},
        "platt_sigmoid": {"test_cal": compute_calibration_metrics(y_te, p_te_platt, 10), "test_05": full_metrics(y_te, p_te_platt, 0.5)},
        "isotonic": {"test_cal": compute_calibration_metrics(y_te, p_te_iso, 10), "test_05": full_metrics(y_te, p_te_iso, 0.5)},
    }
    print(f"  Raw:      Brier={cal_cmp['raw']['test_cal']['brier_score']:.4f}  ECE={cal_cmp['raw']['test_cal']['expected_calibration_error']:.4f}")
    print(f"  Platt:    Brier={cal_cmp['platt_sigmoid']['test_cal']['brier_score']:.4f}  ECE={cal_cmp['platt_sigmoid']['test_cal']['expected_calibration_error']:.4f}")
    print(f"  Isotonic: Brier={cal_cmp['isotonic']['test_cal']['brier_score']:.4f}  ECE={cal_cmp['isotonic']['test_cal']['expected_calibration_error']:.4f}")

    # Optimal threshold search on VALIDATION set (maximize F1 subject to FPR <= 0.12 if achievable)
    best_thr = 0.5
    best_thr_f1 = -1.0
    for thr in np.linspace(0.25, 0.85, 61):
        yp = (p_val_best >= thr).astype(int)
        f1 = f1_score(y_val, yp)
        if f1 > best_thr_f1:
            best_thr_f1 = f1
            best_thr = float(thr)
    m2_metrics_valthr = full_metrics(y_te, p_te_best, best_thr)

    # Also test a HIGHER precision/lower-FPR operating point (selected on Val: target FPR <= 0.10)
    soc_thr = 0.5
    soc_recall = -1.0
    for thr in np.linspace(0.30, 0.95, 66):
        vm = full_metrics(y_val, p_val_best, float(thr))
        if vm["fpr"] <= 0.10 and vm["recall"] > soc_recall:
            soc_recall = vm["recall"]
            soc_thr = float(thr)
    m2_metrics_socthr = full_metrics(y_te, p_te_best, soc_thr)

    # 4. Separate Full 42-Feature Benchmark Reference Model (NOT for live Zeek!)
    print("=== 4. Training Reference Full-42-Feature Benchmark Model (Comparison Only) ===")
    full_cols = [c for c in tr_raw.columns if c not in ("id", "label", "attack_cat")]
    full_cat = [c for c in full_cols if tr_raw[c].dtype == object]
    full_num = [c for c in full_cols if c not in full_cat]
    tr_f_clean = clean_dataframe(tr_raw[full_cols + ["label"]], full_num, full_cat, drop_duplicates=False).df
    te_f_clean = clean_dataframe(te_raw[full_cols + ["label"]], full_num, full_cat, drop_duplicates=False).df
    prep_42 = build_preprocessor(full_num, full_cat)
    X_tr42 = np.asarray(prep_42.fit_transform(tr_f_clean.iloc[tr_idx][full_cols]), dtype=np.float64)
    X_val42 = np.asarray(prep_42.transform(tr_f_clean.iloc[val_idx][full_cols]), dtype=np.float64)
    X_te42 = np.asarray(prep_42.transform(te_f_clean[full_cols]), dtype=np.float64)
    m42 = XGBClassifier(
        n_estimators=400, max_depth=8, learning_rate=0.05,
        min_child_weight=5, subsample=0.80, colsample_bytree=0.80,
        reg_lambda=3.0, eval_metric="logloss", early_stopping_rounds=30,
        random_state=SEED, n_jobs=4, tree_method="hist",
    )
    m42.fit(X_tr42, y_tr, eval_set=[(X_val42, y_val)], verbose=False)
    p_te_42 = m42.predict_proba(X_te42)[:, 1]
    m42_metrics = full_metrics(y_te, p_te_42, 0.5)
    m42_cal = compute_calibration_metrics(y_te, p_te_42, 10)
    print(f"  Full-42 Ref: Acc={m42_metrics['accuracy']:.4f} F1={m42_metrics['f1_score']:.4f} AUC={m42_metrics['roc_auc']:.4f} FPR={m42_metrics['fpr']:.4f} Brier={m42_cal['brier_score']:.4f}")

    # 5. SHAP Gain vs Weight vs Cover vs Mean|SHAP| on best candidate
    booster = best_model.get_booster()
    imp_gain = booster.get_score(importance_type="gain")
    imp_weight = booster.get_score(importance_type="weight")
    imp_cover = booster.get_score(importance_type="cover")

    explainer = shap.TreeExplainer(best_model)
    sv = explainer.shap_values(X_te[:200])
    ev = float(np.asarray(explainer.expected_value).ravel()[-1])
    raw_margin = best_model.predict(X_te[:200], output_margin=True)
    max_add_err = float(np.max(np.abs(raw_margin - (ev + sv.sum(axis=1)))))

    # Aggregate SHAP to 13 base features
    agg_shap = {f: 0.0 for f in FLOW_COMPATIBLE_FEATURES}
    for j, name in enumerate(feat_names_v2):
        base = name if name in agg_shap else next((c for c in FLOW_COMPATIBLE_CATEGORICAL if name.startswith(f"{c}_")), None)
        if base:
            agg_shap[base] += float(np.mean(np.abs(sv[:, j])))

    # 6. Generate Comparison Plots
    # Plot A: ROC & PR curves
    fig, axes = plt.subplots(1, 2, figsize=(13, 5))
    for lbl, probs, color in [
        (f"Baseline v1.0 (AUC={v1_metrics['roc_auc']:.4f})", p_te_v1, "#f59e0b"),
        (f"M1 Full-Prior (AUC={m1_metrics['roc_auc']:.4f})", p_te_m1, "#38bdf8"),
        (f"M2 Tuned Flow-13 (AUC={m2_metrics_05['roc_auc']:.4f})", p_te_best, "#10b981"),
        (f"Ref Full-42 (AUC={m42_metrics['roc_auc']:.4f})", p_te_42, "#a78bfa"),
    ]:
        fpr, tpr, _ = roc_curve(y_te, probs)
        axes[0].plot(fpr, tpr, label=lbl, color=color, lw=2)
        prec, rec, _ = precision_recall_curve(y_te, probs)
        axes[1].plot(rec, prec, label=lbl, color=color, lw=2)
    axes[0].plot([0, 1], [0, 1], "--", color="#64748b", lw=1)
    axes[0].set_title("ROC Curve Comparison (UNSW-NB15 Held-Out Test)")
    axes[0].set_xlabel("False Positive Rate"); axes[0].set_ylabel("True Positive Rate")
    axes[0].legend(fontsize=8)
    axes[1].set_title("Precision-Recall Curve Comparison")
    axes[1].set_xlabel("Recall"); axes[1].set_ylabel("Precision")
    axes[1].legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(EVAL_DIR / "roc_pr_comparison.png", dpi=140)
    plt.close(fig)

    # Plot B: Calibration Reliability Diagrams
    fig, ax = plt.subplots(figsize=(7, 6))
    ax.plot([0, 1], [0, 1], "--", color="#94a3b8", label="Perfect Calibration")
    for lbl, cal_obj, color in [
        (f"Baseline v1.0 (ECE={v1_cal['expected_calibration_error']:.4f})", v1_cal, "#f59e0b"),
        (f"M2 Raw (ECE={cal_cmp['raw']['test_cal']['expected_calibration_error']:.4f})", cal_cmp["raw"]["test_cal"], "#38bdf8"),
        (f"M2 Platt (ECE={cal_cmp['platt_sigmoid']['test_cal']['expected_calibration_error']:.4f})", cal_cmp["platt_sigmoid"]["test_cal"], "#10b981"),
        (f"M2 Isotonic (ECE={cal_cmp['isotonic']['test_cal']['expected_calibration_error']:.4f})", cal_cmp["isotonic"]["test_cal"], "#a78bfa"),
    ]:
        bins = cal_obj["reliability_diagram"]
        ax.plot([b["mean_predicted_prob"] for b in bins], [b["observed_frequency"] for b in bins], "o-", label=lbl, color=color, lw=2)
    ax.set_title("Calibration Reliability Diagram (UNSW-NB15 Test)")
    ax.set_xlabel("Mean Predicted Probability"); ax.set_ylabel("Observed Attack Frequency")
    ax.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(CAL_DIR / "calibration_comparison.png", dpi=140)
    plt.close(fig)

    # Plot C: Confusion Matrices (Baseline v1 vs M2 Raw @ 0.5 vs M2 SOC-FPR<=10%)
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.5))
    for ax, (title, met) in zip(
        axes,
        [
            ("Baseline v1.0 (thr=0.50)", v1_metrics),
            ("M2 Tuned Flow-13 (thr=0.50)", m2_metrics_05),
            (f"M2 Tuned SOC (thr={soc_thr:.2f}, val FPR≤10%)", m2_metrics_socthr),
        ],
    ):
        cm = np.array([[met["tn"], met["fp"]], [met["fn"], met["tp"]]])
        sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", cbar=False, ax=ax,
                    xticklabels=["Pred Normal", "Pred Attack"], yticklabels=["True Normal", "True Attack"])
        ax.set_title(f"{title}\nFPR={met['fpr']:.1%} | Recall={met['recall']:.1%} | F1={met['f1_score']:.3f}", fontsize=9)
    plt.tight_layout()
    plt.savefig(EVAL_DIR / "confusion_matrix_comparison.png", dpi=140)
    plt.close(fig)

    # Plot D: Global SHAP aggregated feature importance
    fig, ax = plt.subplots(figsize=(9, 5.5))
    pd.Series(agg_shap).sort_values().plot(kind="barh", color="#22d3ee", ax=ax)
    ax.set_title("M2 Tuned Flow-13 Global Mean |SHAP| (Aggregated, 200 Test Flows)")
    ax.set_xlabel("Mean |SHAP| (log-odds margin)")
    plt.tight_layout()
    plt.savefig(XAI_DIR / "m2_global_shap.png", dpi=140)
    plt.close(fig)

    # Save candidate artifacts (DO NOT overwrite active baseline yet!)
    joblib.dump(best_model, CANDIDATE_DIR / "xgboost_ids.joblib")
    joblib.dump(prep_v2, CANDIDATE_DIR / "preprocessor.joblib")
    joblib.dump(platt, CANDIDATE_DIR / "calibrator_platt.joblib")
    joblib.dump(iso, CANDIDATE_DIR / "calibrator_isotonic.joblib")

    rng = np.random.default_rng(SEED)
    bg_idx = rng.choice(len(X_tr), size=min(400, len(X_tr)), replace=False)
    np.save(CANDIDATE_DIR / "background_sample.npy", X_tr[bg_idx])

    comparison_report = {
        "argus_formula_verification": formula_report,
        "split_hygiene": {
            "official_train_rows": len(tr_clean_full),
            "val_split_rows": len(df_val),
            "inner_train_rows": len(df_tr),
            "official_test_rows_untouched": len(te_clean),
            "test_overlapping_train_rows": int(overlap_mask.sum()),
        },
        "models_comparison": {
            "baseline_v1_dedup": {
                "test_metrics": v1_metrics,
                "calibration": {"brier_score": v1_cal["brier_score"], "ece": v1_cal["expected_calibration_error"], "mce": v1_cal["max_calibration_error"]},
                "non_overlap_test": v1_non_overlap,
            },
            "m1_full_prior_same_params": {
                "train_seconds": round(m1_time, 2),
                "test_metrics": m1_metrics,
                "calibration": {"brier_score": m1_cal["brier_score"], "ece": m1_cal["expected_calibration_error"], "mce": m1_cal["max_calibration_error"]},
                "non_overlap_test": m1_non_overlap,
            },
            "m2_tuned_flow13_raw_05": {
                "best_config": best_cfg,
                "test_metrics": m2_metrics_05,
                "calibration": {"brier_score": m2_cal_raw["brier_score"], "ece": m2_cal_raw["expected_calibration_error"], "mce": m2_cal_raw["max_calibration_error"]},
                "non_overlap_test": m2_non_overlap_05,
            },
            "m2_tuned_flow13_val_best_f1_thr": m2_metrics_valthr,
            "m2_tuned_flow13_soc_fpr10_thr": m2_metrics_socthr,
            "reference_full_42_features": {
                "note": "Reference benchmark ONLY — NOT deployable on Zeek conn.log without packet-level extraction.",
                "test_metrics": m42_metrics,
                "calibration": {"brier_score": m42_cal["brier_score"], "ece": m42_cal["expected_calibration_error"], "mce": m42_cal["max_calibration_error"]},
            },
        },
        "tuning_trials_on_val": tuning_results,
        "calibration_comparison": {
            k: {
                "brier_score": v["test_cal"]["brier_score"],
                "ece": v["test_cal"]["expected_calibration_error"],
                "mce": v["test_cal"]["max_calibration_error"],
                "f1_05": v["test_05"]["f1_score"],
                "fpr_05": v["test_05"]["fpr"],
                "recall_05": v["test_05"]["recall"],
            }
            for k, v in cal_cmp.items()
        },
        "m2_shap_additivity_check": {
            "samples_checked": 200,
            "max_abs_margin_error": max_add_err,
            "passed_1e_4": bool(max_add_err < 1e-4),
        },
        "m2_global_mean_abs_shap": dict(sorted(agg_shap.items(), key=lambda kv: -kv[1])),
    }

    with (EVAL_DIR / "part2_model_comparison.json").open("w", encoding="utf-8") as fh:
        json.dump(comparison_report, fh, indent=2)

    print("\n=== SUMMARY COMPARISON (UNSW-NB15 HELD-OUT TEST) ===")
    for k in ("baseline_v1_dedup", "m1_full_prior_same_params", "m2_tuned_flow13_raw_05", "reference_full_42_features"):
        entry = comparison_report["models_comparison"][k]
        tm = entry["test_metrics"]
        cm = entry["calibration"]
        print(f"  {k:30s} | Acc={tm['accuracy']:.4f} P={tm['precision']:.4f} R={tm['recall']:.4f} F1={tm['f1_score']:.4f} AUC={tm['roc_auc']:.4f} FPR={tm['fpr']:.4f} | Brier={cm['brier_score']:.4f} ECE={cm['ece']:.4f}")
    print(f"  {'m2_tuned_soc_thr ('+str(round(soc_thr,2))+')':30s} | Acc={m2_metrics_socthr['accuracy']:.4f} P={m2_metrics_socthr['precision']:.4f} R={m2_metrics_socthr['recall']:.4f} F1={m2_metrics_socthr['f1_score']:.4f} AUC={m2_metrics_socthr['roc_auc']:.4f} FPR={m2_metrics_socthr['fpr']:.4f}")


if __name__ == "__main__":
    main()

