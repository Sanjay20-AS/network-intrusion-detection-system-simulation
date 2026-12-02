# Network Intrusion Detection System (IDS) Simulation

A beginner-friendly, locally executable Network Intrusion Detection System (IDS) Simulation built with React + Vite on the frontend and Python + FastAPI on the backend.

## Project Structure

```text
network-ids-simulation/
├── backend/          # FastAPI backend and Pytest tests
├── frontend/         # React + Vite frontend
├── .env.example      # Safe environment variable examples
├── .gitignore
└── README.md
```

## Prerequisites

- Python 3.11+
- Node.js 18+ and npm

## Setup & Run Instructions

### 1. Backend (FastAPI)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

The backend health endpoint is available at `http://localhost:8000/api/health`.

To run backend tests:

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

### 2. Frontend (React + Vite)

```powershell
cd frontend
npm install
npm run dev
```

The frontend runs at `http://localhost:5173` and checks `VITE_API_BASE_URL` (defaulting to `http://localhost:8000`).

## Phase 3: Core Intrusion Detection Engine

> **Note:** This is an educational, offline IDS simulation using synthetic flow records. It is not a production IDS and does not capture live network traffic.

### Detection Rules (`backend/app/ids/detection_rules.py`)
- `RULE-001` **Port-Scan-Like Activity**: Flags sources targeting `>= 5` distinct destination ports within the observation window.
- `RULE-002` **Repeated Connection Attempts**: Flags `(source_ip, destination_ip)` pairs with `>= 5` flows within the observation window.
- `RULE-003` **Repeated Failed Connections**: Flags sources with `>= 3` `FAILED`, `REJECTED`, `RESET`, or `TIMEOUT` flows.
- `RULE-004` **High-Volume Traffic**: Flags flows with `>= 500,000` bytes or `>= 400` packets (deduplicated per `(flow_id, source_ip, destination_ip, timestamp)` so distinct flows from the same source are preserved).
- `RULE-005` **Suspicious DNS Activity**: Flags sources with `>= 10` DNS flows within the observation window.

**Observation Window**: Configured via `DetectionConfig.observation_window_seconds` (default: `60` seconds). Timestamps are parsed in UTC and grouped into deterministic tumbling windows (`floor(60s)`).

### Statistical Anomaly Detection (`backend/app/ids/statistical_detector.py`)
Uses a robust **Median + MAD** modified z-score (`threshold = 3.5`, `min_samples = 5`) on `total_bytes`, `total_packets`, `average_packet_size`, and `bytes_per_second`. Genuinely constant features are skipped safely; nonconstant distributions where `MAD == 0` use a Mean Absolute Deviation (`mean_ad_fallback`) fallback. `ground_truth_label` is stripped before detection.

### API Usage
```bash
curl -X POST http://localhost:8000/api/detection/analyze \
  -H "Content-Type: application/json" \
  -d '{"use_sample": true, "sample_size": 50, "seed": 42}'
```

## Phase 4: Optional Machine Learning, Alert Engine & Risk Scoring

### Optional Isolation Forest (`backend/app/ids/ml_detector.py`)
Isolation Forest is an unsupervised algorithm that isolates unusual flows by randomly splitting numeric traffic features (`total_packets`, `total_bytes`, `average_packet_size`, `packets_per_second`, `bytes_per_second`, `connection_duration`, `source_port_numeric`, `destination_port_numeric`). It is **disabled by default** and imported lazily so the core IDS works even if `scikit-learn` is not installed.

To install optional ML support:
```powershell
cd backend
.\.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
```

### Alert Engine & Risk Scoring (`backend/app/ids/alert_engine.py`)
Findings are converted into deduplicated alerts with deterministic `ALT-...` IDs, sorted by descending `risk_score` (0–100):
- `0–19`: Informational | `20–39`: Low | `40–64`: Medium | `65–84`: High | `85–100`: Critical

> **Simulation Notice:** Alerts and risk scores are educational simulation indicators, not proof of actual malicious activity.

### Alerts API Usage
```bash
curl -X POST http://localhost:8000/api/alerts/analyze \
  -H "Content-Type: application/json" \
  -d '{"use_sample": true, "sample_size": 60, "seed": 42, "enable_ml": false}'
```

## Phase 5: SQLite Persistence & SOC Investigation

> **Note:** This is a local educational SOC simulation (no authentication/RBAC), not a production multi-user SIEM/SOC platform.

### SQLite Architecture (`backend/app/database/`)
- **Database path**: Configured via `DATABASE_PATH` (defaults to `data/ids_simulation.db`).
- **Automatic initialization**: `init_db()` runs on FastAPI startup (`CREATE TABLE IF NOT EXISTS`) without resetting existing data.
- **Tables**:
  - `analysis_runs`: Stores `run_id`, `created_at`, `total_flows_analyzed`, `total_alerts_generated`, `severity_counts`, `ml_enabled`, `ml_status`.
  - `alerts`: Stores alert details, `status` (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`), `first_seen`, `last_seen`, and `occurrence_count`.
  - `investigation_notes`: Stores analyst notes linked to `alerts(alert_id)` via foreign key.
- **Repeated Alerts**: Re-ingesting an existing `alert_id` increments `occurrence_count` and updates `last_seen` and `evidence` while **preserving** the analyst's `status`, `first_seen`, and `investigation_notes`.

### SOC Investigation Endpoints
- `GET /api/alerts` — List alerts with filters (`severity`, `status`, `category`, `source_ip`, `rule_id`, `start_time`, `end_time`) and pagination (`page`, `page_size`).
- `GET /api/alerts/summary` — Aggregate counts by severity, status, and total analysis runs.
- `GET /api/alerts/{alert_id}` — Full alert details and investigation notes.
- `PATCH /api/alerts/{alert_id}/status` — Update status (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`).
- `POST /api/alerts/{alert_id}/notes` — Add an investigation note (1–2000 chars).
