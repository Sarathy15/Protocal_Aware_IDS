"""Interactive secure setup helper for PostgreSQL 17, WSL2 Zeek/Suricata, and Threat Intel API keys.

Reads secrets with getpass (not echoed to terminal or chat logs) and updates `.env` directly.
Verifies PostgreSQL connectivity (optionally creating `protocol_aware_ids` DB) and pings any
configured Threat Intelligence provider safely.
"""

from __future__ import annotations

import asyncio
import getpass
import sys
from pathlib import Path
from urllib.parse import quote_plus

import psycopg2
from psycopg2.extensions import ISOLATION_LEVEL_AUTOCOMMIT

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_PATH = PROJECT_ROOT / ".env"

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def read_env_lines() -> list[str]:
    if not ENV_PATH.is_file():
        return []
    return ENV_PATH.read_text(encoding="utf-8").splitlines()


def set_env_value(lines: list[str], key: str, value: str) -> list[str]:
    prefix = f"{key}="
    updated = False
    out: list[str] = []
    for line in lines:
        if line.startswith(prefix):
            out.append(f"{key}={value}")
            updated = True
        else:
            out.append(line)
    if not updated:
        out.append(f"{key}={value}")
    return out


def setup_postgresql(lines: list[str]) -> list[str]:
    print("\n=== 1. PostgreSQL 17 Setup ===")
    ans = input("Configure local PostgreSQL 17 now? [y/N]: ").strip().lower()
    if ans != "y":
        print("Skipped PostgreSQL (keeping current DATABASE_URL).")
        return lines

    user = input("PostgreSQL username [postgres]: ").strip() or "postgres"
    host = input("Host [localhost]: ").strip() or "localhost"
    port = input("Port [5432]: ").strip() or "5432"
    db_name = input("Database name [protocol_aware_ids]: ").strip() or "protocol_aware_ids"
    password = getpass.getpass(f"Password for '{user}' (hidden): ")

    try:
        conn = psycopg2.connect(host=host, port=int(port), user=user, password=password, dbname="postgres", connect_timeout=5)
        conn.set_isolation_level(ISOLATION_LEVEL_AUTOCOMMIT)
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db_name,))
        exists = cur.fetchone() is not None
        if not exists:
            cur.execute(f'CREATE DATABASE "{db_name}"')
            print(f"Created PostgreSQL database '{db_name}'.")
        else:
            print(f"PostgreSQL database '{db_name}' already exists.")
        cur.close()
        conn.close()

        enc_pw = quote_plus(password)
        db_url = f"postgresql+psycopg2://{user}:{enc_pw}@{host}:{port}/{db_name}"
        lines = set_env_value(lines, "DATABASE_URL", db_url)
        print("OK: DATABASE_URL updated for PostgreSQL 17.")
    except Exception as exc:
        print(f"ERROR connecting to PostgreSQL: {exc}")
        print("Keeping previous DATABASE_URL unchanged.")
    return lines


def setup_threat_intel_keys(lines: list[str]) -> list[str]:
    print("\n=== 2. Free Threat Intelligence API Keys ===")
    print("Press Enter to skip any key. Signup links (all have free tiers):")
    providers = [
        ("OTX_API_KEY", "AlienVault OTX", "https://otx.alienvault.com/ -> Settings -> API Key"),
        ("ABUSEIPDB_API_KEY", "AbuseIPDB", "https://www.abuseipdb.com/account/api"),
        ("URLHAUS_AUTH_KEY", "abuse.ch URLhaus", "https://auth.abuse.ch/"),
        ("GREYNOISE_API_KEY", "GreyNoise Community (optional)", "https://viz.greynoise.io/account/api-key"),
    ]
    for env_key, label, url in providers:
        print(f"\n{label} ({url})")
        val = getpass.getpass(f"  Paste {env_key} (hidden, Enter to skip): ").strip()
        if val:
            lines = set_env_value(lines, env_key, val)
            print(f"  Saved {env_key} to .env.")
        else:
            print(f"  Skipped {env_key}.")
    return lines


def setup_sensors_env(lines: list[str]) -> list[str]:
    print("\n=== 3. Zeek & Suricata Sensor Settings (WSL2) ===")
    ans = input("Enable WSL2 sensor mode (after installing Ubuntu + setup_wsl_sensors.sh)? [y/N]: ").strip().lower()
    if ans == "y":
        distro = input("WSL distro name [Ubuntu]: ").strip() or "Ubuntu"
        iface = input("Authorized WSL network interface [eth0]: ").strip() or "eth0"
        lines = set_env_value(lines, "USE_WSL_FOR_SENSORS", "true")
        lines = set_env_value(lines, "WSL_DISTRO", distro)
        lines = set_env_value(lines, "NETWORK_INTERFACE", iface)
        print(f"Updated sensor config: USE_WSL_FOR_SENSORS=true, WSL_DISTRO={distro}, NETWORK_INTERFACE={iface}")
    else:
        print("Skipped WSL2 sensor toggle.")
    return lines


async def verify_threat_intel() -> None:
    from backend.config import get_settings
    get_settings.cache_clear()
    settings = get_settings()
    from backend.threat_intelligence.threat_service import ThreatIntelService
    svc = ThreatIntelService(settings)
    print("\n=== Live Provider Connectivity Check (using public DNS 1.1.1.1) ===")
    status = svc.provider_status()
    for name, info in status.items():
        print(f"  {name}: configured={info['configured']}")
    if any(info["configured"] for info in status.values()):
        res = await svc.lookup_ip("1.1.1.1")
        for item in res["results"]:
            print(f"  -> {item['provider']}: status={item['status']}" + (f" ({item.get('message')})" if item.get("message") else ""))


def main() -> None:
    print("SentinelXAI — Secure Local Setup Helper")
    print(f"Target env file: {ENV_PATH}")
    lines = read_env_lines()
    lines = setup_postgresql(lines)
    lines = setup_threat_intel_keys(lines)
    lines = setup_sensors_env(lines)

    ENV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\nSaved .env successfully (never committed; listed in .gitignore).")

    if input("\nRun live Threat Intelligence connectivity check now? [y/N]: ").strip().lower() == "y":
        asyncio.run(verify_threat_intel())

    print("\nNext step: restart the FastAPI backend so new .env values take effect!")


if __name__ == "__main__":
    main()

