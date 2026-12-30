"""Environment diagnostic script for Phase 1 verification.

Checks OS, Python version, installed required packages, Node/npm,
external sensors (Zeek, Suricata), database connectivity tools, and project structure.
"""

from __future__ import annotations

import importlib.metadata
import json
import platform
import shutil
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_DIRS = [
    "backend/monitoring",
    "backend/ingestion",
    "backend/feature_engineering",
    "backend/preprocessing",
    "backend/models",
    "backend/explainability",
    "backend/threat_intelligence",
    "backend/verification",
    "backend/reliability",
    "backend/database",
    "backend/api",
    "backend/services",
    "backend/config_files",
    "backend/models_storage",
    "frontend/src/components",
    "frontend/src/pages",
    "frontend/src/layouts",
    "frontend/src/services",
    "frontend/src/hooks",
    "frontend/src/assets",
    "notebooks",
    "results/model_evaluation",
    "results/explanation_results",
    "results/verification_results",
    "results/reliability_results",
    "tests",
    "data/logs/zeek",
    "data/logs/suricata",
]

REQUIRED_PYTHON_PACKAGES = [
    "fastapi",
    "uvicorn",
    "pydantic",
    "pydantic-settings",
    "httpx",
    "pyyaml",
    "sqlalchemy",
    "alembic",
    "psycopg2-binary",
    "numpy",
    "pandas",
    "scipy",
    "scikit-learn",
    "xgboost",
    "imbalanced-learn",
    "joblib",
    "shap",
    "lime",
    "matplotlib",
    "reportlab",
    "pytest",
]

EXTERNAL_BINARIES = [
    "node",
    "npm",
    "git",
    "docker",
    "wsl",
    "psql",
    "zeek",
    "suricata",
    "redis-server",
]


def check_environment() -> dict:
    """Inspect runtime environment and return a structured report."""
    packages = {}
    for pkg in REQUIRED_PYTHON_PACKAGES:
        try:
            packages[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            packages[pkg] = None

    binaries = {b: shutil.which(b) for b in EXTERNAL_BINARIES}
    missing_dirs = [d for d in REQUIRED_DIRS if not (PROJECT_ROOT / d).is_dir()]

    return {
        "os": platform.platform(),
        "python_version": sys.version.split()[0],
        "python_executable": sys.executable,
        "project_root": str(PROJECT_ROOT),
        "missing_directories": missing_dirs,
        "python_packages": packages,
        "missing_packages": [k for k, v in packages.items() if v is None],
        "external_binaries": binaries,
    }


if __name__ == "__main__":
    report = check_environment()
    print(json.dumps(report, indent=2))
