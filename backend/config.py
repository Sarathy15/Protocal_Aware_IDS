"""Centralized configuration for the Protocol-Aware Explainable IDS backend.

All secrets and environment-specific paths are loaded from environment variables
or a local .env file using pydantic-settings. API keys are never exposed to the frontend.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Typed application settings loaded from environment / .env file."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = "Protocol-Aware Explainable IDS"
    app_env: str = "development"
    app_host: str = "0.0.0.0"
    app_port: int = 8000
    log_level: str = "INFO"
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Database
    database_url: str = (
        "postgresql+psycopg2://postgres:postgres@localhost:5432/protocol_aware_ids"
    )

    # Optional Redis Cache
    redis_url: str = ""

    # Network Monitoring
    network_interface: str = ""
    zeek_enabled: bool = True
    zeek_binary_path: str = "zeek"
    zeek_conn_log_path: str = str(PROJECT_ROOT / "data" / "logs" / "zeek" / "conn.log")
    suricata_enabled: bool = True
    suricata_binary_path: str = "suricata"
    suricata_eve_log_path: str = str(
        PROJECT_ROOT / "data" / "logs" / "suricata" / "eve.json"
    )
    use_wsl_for_sensors: bool = False
    wsl_distro: str = "Ubuntu"
    poll_interval_seconds: float = Field(default=1.0, gt=0.05, le=60.0)

    # ML Artifacts & Config Files
    model_path: str = str(
        PROJECT_ROOT / "backend" / "models_storage" / "xgboost_ids.joblib"
    )
    preprocessor_path: str = str(
        PROJECT_ROOT / "backend" / "models_storage" / "preprocessor.joblib"
    )
    model_metadata_path: str = str(
        PROJECT_ROOT / "backend" / "models_storage" / "model_metadata.json"
    )
    feature_mapping_path: str = str(
        PROJECT_ROOT / "backend" / "config_files" / "feature_mapping.yaml"
    )
    constraint_rules_path: str = str(
        PROJECT_ROOT / "backend" / "config_files" / "constraint_rules.yaml"
    )

    # Threat Intelligence (server-side only)
    otx_api_key: str = ""
    abuseipdb_api_key: str = ""
    urlhaus_auth_key: str = ""
    greynoise_api_key: str = ""
    threat_intel_timeout_seconds: float = Field(default=10.0, gt=1.0, le=60.0)
    threat_intel_cache_ttl_seconds: int = Field(default=3600, ge=60)

    # Explainability & Attribution Verification
    random_seed: int = 42
    shap_max_background_samples: int = Field(default=100, ge=10, le=2000)
    lime_num_features: int = Field(default=10, ge=1, le=50)
    lime_num_samples: int = Field(default=500, ge=100, le=5000)
    verification_directional_threshold: float = Field(default=0.6, ge=0.0, le=1.0)
    verification_stability_threshold: float = Field(default=0.7, ge=0.0, le=1.0)

    @property
    def cors_origins(self) -> List[str]:
        """Parse comma-separated CORS allowed origins."""
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    def resolve_path(self, raw_path: str) -> Path:
        """Resolve relative paths against the project root."""
        p = Path(raw_path)
        return p if p.is_absolute() else (PROJECT_ROOT / p).resolve()

    def threat_intel_provider_status(self) -> dict[str, bool]:
        """Return configuration state without exposing secret API keys."""
        return {
            "otx": bool(self.otx_api_key),
            "abuseipdb": bool(self.abuseipdb_api_key),
            # URLhaus public lookups work without a key; auth key is optional/recent policy
            "urlhaus_auth_key_set": bool(self.urlhaus_auth_key),
            "greynoise": bool(self.greynoise_api_key),
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached singleton Settings instance."""
    return Settings()
