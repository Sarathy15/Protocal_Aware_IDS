# SentinelXAI — Protocol-Aware Explainable Network Intrusion Detection System

A real-time, protocol-aware, explainable network intrusion detection and feature attribution verification platform built with **Zeek**, **Suricata**, **FastAPI**, **XGBoost**, **SHAP**, **LIME**, **SQLAlchemy** (PostgreSQL-ready / SQLite out-of-the-box), free threat intelligence APIs (**AlienVault OTX**, **AbuseIPDB**, **URLhaus**, optional **GreyNoise**), and a responsive **React + Vite + Tailwind CSS** dashboard.

---

## Verified Model Performance (UNSW-NB15, Real Held-Out Evaluation)

Trained strictly on the **13 flow-compatible features** observable in both **UNSW-NB15** and **Zeek `conn.log`** (`dur, spkts, dpkts, sbytes, dbytes, rate, sload, dload, smean, dmean, proto, service, state`), with `RobustScaler` + `OneHotEncoder` fitted **only on the training split** (zero data leakage):

| Metric | Value |
| --- | --- |
| Training Rows (deduplicated) | `82,646` |
| Official Test Rows | `82,332` |
| Accuracy | `86.75%` |
| Precision | `81.78%` |
| Recall | `97.69%` |
| F1-Score | `89.03%` |
| ROC-AUC | `0.9786` |
| Brier Score | `0.0791` |
| Expected Calibration Error (ECE) | `0.0871` |

> Raw XGBoost probabilities are **not** presented as calibrated confidence; ECE and Brier Score are tracked separately on the Reliability Assessment page.

---

## Quick Start (Run Backend + Dashboard)

### 1. Backend API (FastAPI on `http://127.0.0.1:8000`)

```powershell
cd "c:\Users\Madava\Downloads\8th sem\TARP\Protocol_Aware_IDS"
.\.venv\Scripts\uvicorn.exe backend.main:app --host 127.0.0.1 --port 8000 --reload
```

### 2. Frontend Dashboard (React + Vite on `http://127.0.0.1:5173`)

```powershell
cd "c:\Users\Madava\Downloads\8th sem\TARP\Protocol_Aware_IDS\frontend"
npm run dev
```

Open **`http://127.0.0.1:5173`** (or **`http://localhost:5173`**).

### 3. Run Automated Tests

```powershell
.\.venv\Scripts\pytest.exe tests\test_phase1_setup.py tests\test_core_pipeline.py -v
```

### 4. Retrain XGBoost Model

```powershell
.\.venv\Scripts\python.exe backend\models\train.py --train-csv data\datasets\UNSW_NB15_training-set.csv --test-csv data\datasets\UNSW_NB15_testing-set.csv
```

---

## Switching to PostgreSQL 17

Local PostgreSQL 17 is running on this machine, while `.env` currently uses SQLite (`sqlite:///./data/protocol_aware_ids.db`) because the default `postgres:postgres` password was rejected. To switch to PostgreSQL 17:

1. Create the database `protocol_aware_ids` in pgAdmin / `psql`.
2. Update `DATABASE_URL` in `.env`:
   ```env
   DATABASE_URL=postgresql+psycopg2://postgres:YOUR_PASSWORD@localhost:5432/protocol_aware_ids
   ```
3. Restart FastAPI (`Base.metadata.create_all` or Alembic creates all 10 tables automatically).

---

## Live Zeek & Suricata Setup (WSL2)

See [docs/ZEEK_SURICATA_SETUP.md](docs/ZEEK_SURICATA_SETUP.md) and run `scripts/setup_wsl_sensors.sh` inside WSL2 Ubuntu. Config files are provided at:
- `backend/config_files/zeek_local.zeek`
- `backend/config_files/suricata_ids.yaml`

---

## Threat Intelligence API Keys (Optional, Free Tiers)

Set server-side only inside `.env` (never exposed to the frontend):
- `OTX_API_KEY` — AlienVault OTX
- `ABUSEIPDB_API_KEY` — AbuseIPDB
- `URLHAUS_AUTH_KEY` — abuse.ch URLhaus
- `GREYNOISE_API_KEY` — Optional GreyNoise Community API

Private/internal/loopback IP addresses are blocked from external lookups automatically.

---

## Research Integrity & Limitations

- Only monitor **authorized** network interfaces.
- Suricata alerts are informational security events, not definitive proof of malicious activity.
- Feature mapping strictly separates **captured**, **derived**, and **unavailable** features; records missing required features are marked `Unsupported` rather than silently imputed.
- Flow-level constraint checks do **not** claim packet-level TCP flag/option verification.
- Experimental perturbations are strictly tagged `is_experimental=True` and isolated from captured network events.
