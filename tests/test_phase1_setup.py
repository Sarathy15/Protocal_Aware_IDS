"""Phase 1 smoke tests verifying project structure and configuration loading."""

from __future__ import annotations

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import Settings, get_settings  # noqa: E402


def test_required_directories_exist() -> None:
    expected = [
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
    missing = [d for d in expected if not (PROJECT_ROOT / d).is_dir()]
    assert not missing, f"Missing directories: {missing}"


def test_key_files_exist() -> None:
    expected_files = [
        ".env.example",
        ".gitignore",
        "backend/requirements.txt",
        "backend/config.py",
        "scripts/check_env.py",
    ]
    missing = [f for f in expected_files if not (PROJECT_ROOT / f).is_file()]
    assert not missing, f"Missing files: {missing}"


def test_settings_load_defaults() -> None:
    settings = Settings()
    assert settings.app_name == "Protocol-Aware Explainable IDS"
    assert isinstance(settings.cors_origins, list)
    assert len(settings.cors_origins) >= 1
    assert settings.random_seed == 42
    assert settings.resolve_path("backend/config.py").is_file()


def test_threat_intel_status_never_exposes_secrets() -> None:
    settings = get_settings()
    status = settings.threat_intel_provider_status()
    assert set(status.keys()) == {"otx", "abuseipdb", "urlhaus_auth_key_set", "greynoise"}
    assert all(isinstance(v, bool) for v in status.values())
