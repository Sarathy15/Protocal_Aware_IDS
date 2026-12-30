"""Reusable preprocessing pipeline for training and live inference.

Key ML integrity rules:
- Never fit transformers on test or live records.
- Handle missing values, duplicates, and infinite values deterministically.
- Preserve exact feature ordering between training and inference.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, RobustScaler

# Compact flow-compatible feature set observable from BOTH UNSW-NB15 and Zeek conn.log
FLOW_COMPATIBLE_NUMERIC = [
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sload",
    "dload",
    "smean",
    "dmean",
]
FLOW_COMPATIBLE_CATEGORICAL = ["proto", "service", "state"]
FLOW_COMPATIBLE_FEATURES = FLOW_COMPATIBLE_NUMERIC + FLOW_COMPATIBLE_CATEGORICAL


@dataclass
class CleanedDataset:
    """Summary of preprocessing cleanup applied to training data."""

    df: pd.DataFrame
    initial_rows: int
    duplicates_removed: int
    infs_replaced: int


def clean_dataframe(
    df: pd.DataFrame,
    numeric_features: list[str],
    categorical_features: list[str],
    drop_duplicates: bool = True,
) -> CleanedDataset:
    """Clean raw DataFrame: standardize column names, replace infs, optionally drop duplicates."""
    work = df.copy()
    work.columns = [str(c).strip().lower() for c in work.columns]
    initial_rows = len(work)

    infs_replaced = 0
    for col in numeric_features:
        if col in work.columns:
            work[col] = pd.to_numeric(work[col], errors="coerce")
            inf_mask = np.isinf(work[col].to_numpy(dtype=np.float64, na_value=0.0))
            infs_replaced += int(inf_mask.sum())
            work.loc[inf_mask, col] = np.nan

    for col in categorical_features:
        if col in work.columns:
            work[col] = work[col].fillna("-").astype(str).str.strip()
            if col in ("proto", "service"):
                work[col] = work[col].str.lower()
            elif col == "state":
                work[col] = work[col].str.upper()

    dups_removed = 0
    if drop_duplicates:
        cols_present = [c for c in numeric_features + categorical_features if c in work.columns]
        if cols_present:
            before = len(work)
            work = work.drop_duplicates(subset=cols_present, keep="first")
            dups_removed = before - len(work)

    return CleanedDataset(
        df=work.reset_index(drop=True),
        initial_rows=initial_rows,
        duplicates_removed=dups_removed,
        infs_replaced=infs_replaced,
    )


def build_preprocessor(
    numeric_features: list[str],
    categorical_features: list[str],
) -> ColumnTransformer:
    """Build scikit-learn ColumnTransformer with median imputation, RobustScaler, and OneHotEncoder."""
    numeric_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", RobustScaler()),
        ]
    )
    categorical_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="constant", fill_value="-")),
            ("encoder", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("num", numeric_pipeline, numeric_features),
            ("cat", categorical_pipeline, categorical_features),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )


def records_to_ordered_df(
    records: list[dict[str, Any]],
    required_features: list[str],
    numeric_features: list[str],
    categorical_features: list[str],
) -> pd.DataFrame:
    """Convert raw dict records into an ordered DataFrame ready for the saved preprocessor."""
    df = pd.DataFrame(records)
    for col in required_features:
        if col not in df.columns:
            raise ValueError(f"Missing required model feature: '{col}'")
    df = df[required_features].copy()
    cleaned = clean_dataframe(
        df,
        numeric_features=numeric_features,
        categorical_features=categorical_features,
        drop_duplicates=False,
    )
    return cleaned.df


def get_transformed_feature_names(preprocessor: ColumnTransformer) -> list[str]:
    """Return exact output feature names of a fitted ColumnTransformer."""
    return [str(name) for name in preprocessor.get_feature_names_out()]

