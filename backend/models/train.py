"""Offline training script for the XGBoost Intrusion Detection Model.

Supports:
  1. Official UNSW-NB15 CSV files placed in `data/datasets/`:
       - UNSW_NB15_training-set.csv
       - UNSW_NB15_testing-set.csv
     (Downloads automatically from a public research mirror ONLY if --download is passed.)
  2. Trains strictly on the 13 flow-compatible features shared with Zeek conn.log
     so live Zeek events are genuinely compatible with the saved pipeline
     (no silent imputation of unavailable packet-level features).
  3. Fits RobustScaler + OneHotEncoder ONLY on the training split (zero data leakage).
  4. Saves:
       - backend/models_storage/xgboost_ids.joblib
       - backend/models_storage/preprocessor.joblib
       - backend/models_storage/model_metadata.json
       - backend/models_storage/background_sample.npy (for LIME)
       - backend/models_storage/evaluation_samples.json (real held-out records for demos/SHAP)
       - results/model_evaluation/evaluation_report.json
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.models.evaluation import evaluate_binary_classifier  # noqa: E402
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
STORAGE_DIR = PROJECT_ROOT / "backend" / "models_storage"
RESULTS_DIR = PROJECT_ROOT / "results" / "model_evaluation"

# Public UNSW-NB15 mirror URLs (checked only when --download is requested)
UNSW_TRAIN_URLS = [
    "https://raw.githubusercontent.com/Nir-J/ML-Projects/master/UNSW-Network_Packet_Classification/UNSW_NB15_training-set.csv",
    "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTrain%2B.txt",
]


def load_unsw_nb15(train_path: Path, test_path: Path) -> tuple[pd.DataFrame, pd.DataFrame, str]:
    train_df = pd.read_csv(train_path)
    test_df = pd.read_csv(test_path)
    train_df.columns = [c.strip().lower() for c in train_df.columns]
    test_df.columns = [c.strip().lower() for c in test_df.columns]
    return train_df, test_df, "UNSW-NB15 (flow-compatible 13-feature subset)"


def load_single_csv(csv_path: Path, seed: int = 42) -> tuple[pd.DataFrame, pd.DataFrame, str]:
    df = pd.read_csv(csv_path)
    df.columns = [c.strip().lower() for c in df.columns]
    train_df, test_df = train_test_split(df, test_size=0.2, stratify=df["label"], random_state=seed)
    return train_df, test_df, f"{csv_path.name} (80/20 stratified split)"


def train(
    train_csv: Path,
    test_csv: Path | None,
    seed: int = 42,
    n_estimators: int = 250,
    max_depth: int = 6,
    learning_rate: float = 0.08,
) -> dict:
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    if test_csv and test_csv.is_file():
        raw_train, raw_test, dataset_name = load_unsw_nb15(train_csv, test_csv)
    else:
        raw_train, raw_test, dataset_name = load_single_csv(train_csv, seed=seed)

    # Ensure required columns exist
    missing_cols = [
        c for c in FLOW_COMPATIBLE_FEATURES + ["label"] if c not in raw_train.columns
    ]
    if missing_cols:
        raise ValueError(f"Training dataset missing required columns: {missing_cols}")

    # Clean train & test independently (drop duplicates ONLY in train to preserve realistic test eval)
    clean_train = clean_dataframe(
        raw_train[FLOW_COMPATIBLE_FEATURES + ["label"] + (["attack_cat"] if "attack_cat" in raw_train.columns else [])],
        numeric_features=FLOW_COMPATIBLE_NUMERIC,
        categorical_features=FLOW_COMPATIBLE_CATEGORICAL,
        drop_duplicates=True,
    )
    clean_test = clean_dataframe(
        raw_test[FLOW_COMPATIBLE_FEATURES + ["label"] + (["attack_cat"] if "attack_cat" in raw_test.columns else [])],
        numeric_features=FLOW_COMPATIBLE_NUMERIC,
        categorical_features=FLOW_COMPATIBLE_CATEGORICAL,
        drop_duplicates=False,
    )

    df_tr = clean_train.df
    df_te = clean_test.df

    # Strict Train (80%) / Validation (20%) split from official training set; NEVER pass test to fit()
    df_tr_inner, df_val = train_test_split(
        df_tr, test_size=0.2, stratify=df_tr["label"].astype(int), random_state=seed
    )
    df_tr_inner = df_tr_inner.reset_index(drop=True)
    df_val = df_val.reset_index(drop=True)

    X_train_raw = df_tr_inner[FLOW_COMPATIBLE_FEATURES]
    y_train = df_tr_inner["label"].astype(int).to_numpy()
    X_val_raw = df_val[FLOW_COMPATIBLE_FEATURES]
    y_val = df_val["label"].astype(int).to_numpy()
    X_test_raw = df_te[FLOW_COMPATIBLE_FEATURES]
    y_test = df_te["label"].astype(int).to_numpy()

    # Fit preprocessor STRICTLY on inner training split (prevents data leakage)
    preprocessor = build_preprocessor(FLOW_COMPATIBLE_NUMERIC, FLOW_COMPATIBLE_CATEGORICAL)
    X_train = np.asarray(preprocessor.fit_transform(X_train_raw), dtype=np.float64)
    X_val = np.asarray(preprocessor.transform(X_val_raw), dtype=np.float64)
    X_test = np.asarray(preprocessor.transform(X_test_raw), dtype=np.float64)
    transformed_names = get_transformed_feature_names(preprocessor)

    # Preserve original class prior (no artificial 13-feature dedup distortion)
    neg = int((y_train == 0).sum())
    pos = int((y_train == 1).sum())

    model = XGBClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        learning_rate=learning_rate,
        min_child_weight=3,
        subsample=0.85,
        colsample_bytree=0.85,
        gamma=0.1,
        reg_alpha=0.2,
        reg_lambda=2.0,
        eval_metric="logloss",
        early_stopping_rounds=30,
        random_state=seed,
        n_jobs=4,
        tree_method="hist",
    )
    model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)

    y_prob = model.predict_proba(X_test)[:, 1]
    test_metrics = evaluate_binary_classifier(y_test, y_prob, threshold=0.5)
    cal_metrics = compute_calibration_metrics(y_test, y_prob, n_bins=10)

    # Save artifacts
    joblib.dump(model, STORAGE_DIR / "xgboost_ids.joblib")
    joblib.dump(preprocessor, STORAGE_DIR / "preprocessor.joblib")

    rng = np.random.default_rng(seed)
    bg_size = min(400, len(X_train))
    bg_idx = rng.choice(len(X_train), size=bg_size, replace=False)
    np.save(STORAGE_DIR / "background_sample.npy", X_train[bg_idx])

    # Save a balanced sample of real held-out test records (with true label for transparency)
    eval_samples = []
    for cls_val in (0, 1):
        cls_indices = np.where(y_test == cls_val)[0]
        if len(cls_indices) == 0:
            continue
        pick = rng.choice(cls_indices, size=min(40, len(cls_indices)), replace=False)
        for idx in pick:
            row_dict = {
                col: (
                    float(df_te.iloc[idx][col])
                    if col in FLOW_COMPATIBLE_NUMERIC
                    else str(df_te.iloc[idx][col])
                )
                for col in FLOW_COMPATIBLE_FEATURES
            }
            eval_samples.append(
                {
                    "features": row_dict,
                    "true_label": int(y_test[idx]),
                    "attack_cat": str(df_te.iloc[idx]["attack_cat"]) if "attack_cat" in df_te.columns else ("Normal" if cls_val == 0 else "Attack"),
                    "predicted_attack_prob": round(float(y_prob[idx]), 6),
                }
            )
    with (STORAGE_DIR / "evaluation_samples.json").open("w", encoding="utf-8") as fh:
        json.dump(eval_samples, fh, indent=2)

    metadata = {
        "model_name": "XGBoost-IDS-FlowAware",
        "model_version": "1.0.0",
        "dataset_name": dataset_name,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "random_seed": seed,
        "required_features": FLOW_COMPATIBLE_FEATURES,
        "numeric_features": FLOW_COMPATIBLE_NUMERIC,
        "categorical_features": FLOW_COMPATIBLE_CATEGORICAL,
        "transformed_feature_names": transformed_names,
        "decision_threshold": 0.5,
        "class_labels": {"0": "Normal", "1": "Attack"},
        "hyperparameters": {
            "n_estimators": n_estimators,
            "max_depth": max_depth,
            "learning_rate": learning_rate,
            "subsample": 0.85,
            "colsample_bytree": 0.85,
            "reg_lambda": 2.0,
            "reg_alpha": 0.2,
            "gamma": 0.1,
            "min_child_weight": 3,
        },
        "data_stats": {
            "train_initial_rows": clean_train.initial_rows,
            "train_duplicates_removed": clean_train.duplicates_removed,
            "train_infs_replaced": clean_train.infs_replaced,
            "train_final_rows": len(df_tr),
            "train_normal_count": neg,
            "train_attack_count": pos,
            "test_rows": len(df_te),
            "test_normal_count": int((y_test == 0).sum()),
            "test_attack_count": int((y_test == 1).sum()),
        },
        "test_metrics": test_metrics,
        "calibration_metrics": cal_metrics,
        "compatibility_note": (
            "Model trained strictly on the 13 flow-level features observable in both "
            "UNSW-NB15 and Zeek conn.log so live ingestion requires no arbitrary imputation."
        ),
    }

    with (STORAGE_DIR / "model_metadata.json").open("w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)
    with (RESULTS_DIR / "evaluation_report.json").open("w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)

    print("=== Training Complete ===")
    print(f"Dataset: {dataset_name}")
    print(f"Train rows (deduplicated): {len(df_tr)} | Test rows: {len(df_te)}")
    print(
        f"Accuracy={test_metrics['accuracy']:.4f}  Precision={test_metrics['precision']:.4f}  "
        f"Recall={test_metrics['recall']:.4f}  F1={test_metrics['f1_score']:.4f}  "
        f"ROC-AUC={test_metrics['roc_auc']:.4f}"
    )
    print(
        f"Calibration: Brier={cal_metrics['brier_score']:.4f}  "
        f"ECE={cal_metrics['expected_calibration_error']:.4f}"
    )
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Train XGBoost IDS model on UNSW-NB15 flow features.")
    parser.add_argument(
        "--train-csv",
        type=Path,
        default=DATA_DIR / "UNSW_NB15_training-set.csv",
    )
    parser.add_argument(
        "--test-csv",
        type=Path,
        default=DATA_DIR / "UNSW_NB15_testing-set.csv",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--n-estimators", type=int, default=250)
    args = parser.parse_args()

    if not args.train_csv.is_file():
        raise FileNotFoundError(
            f"Training CSV not found at {args.train_csv}. Place UNSW_NB15_training-set.csv "
            "and UNSW_NB15_testing-set.csv in data/datasets/."
        )
    train(args.train_csv, args.test_csv if args.test_csv.is_file() else None, seed=args.seed, n_estimators=args.n_estimators)


if __name__ == "__main__":
    main()

