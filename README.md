# Network Intrusion Detection System (IDS) Simulation

An educational, locally executable **Network Intrusion Detection System (IDS) Simulation** featuring synthetic offline traffic generation, rule-based and statistical anomaly detection, optional Scikit-learn Isolation Forest ML, deterministic risk-scored alerts, SQLite persistence, and a React SOC dashboard.

> **Safe-Use Statement:** This project is an **educational offline simulation** using synthetic network-flow records only. It does **not** perform live packet capture, external network scanning, or real-world attacks, and is not intended for production network monitoring.

---

## 1. Project Objectives & Key Features

- **Synthetic Offline Traffic**: Reproducible `TCP`, `UDP`, `ICMP`, and `DNS` flow generation across 7 normal and simulated suspicious scenarios.
- **Core Detection Engine**: 5 explainable rule-based detectors (`RULE-001`–`RULE-005`) with UTC tumbling observation windows (`60s` default) + Median/MAD statistical anomaly detection (with Mean AD fallback).
- **Optional Machine Learning**: Lazy-loaded `IsolationForest` detector (`disabled` by default) that never uses `ground_truth_label` or identifiers.
- **Risk Scoring & Alerts**: Deterministic `ALT-...` IDs, 0–100 risk scores, 5 severity bands (`Informational`–`Critical`), and deduplication.
- **SQLite Persistence & SOC Workflow**: Persistent `analysis_runs`, `alerts`, and `investigation_notes` with status transitions (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`).
- **React SOC Dashboard**: Overview KPIs, severity/status charts, filtered/paginated alerts table, investigation panel, traffic/ML controls, and printable/JSON-exportable incident reports.

---

## 2. Technology Stack

- **Frontend**: React 18, Vite 6, Vitest, React Testing Library
- **Backend**: Python 3.11+, FastAPI, Uvicorn, Pydantic, Pandas, NumPy, Pytest
- **Database**: SQLite (`sqlite3` standard library)
- **Optional ML**: Scikit-learn (`IsolationForest`)

---

## 3. System Architecture

```mermaid
flowchart LR
    UI["React SOC Dashboard (Vite)"] -->|HTTP JSON| API["FastAPI Backend"]
    API --> GEN["Synthetic Traffic Generator & Preprocessor"]
    GEN --> DET["Detection Engine (Rules + Statistical MAD + Optional ML)"]
    DET --> ALERT["Alert Engine & Risk Scoring"]
    ALERT --> DB[("SQLite (runs, alerts, notes)")]
```

---

## 4. Project Directory Structure

```text
network-intrusion-detection-system-simulation/
├── backend/
│   ├── app/
│   │   ├── api/          # health.py, traffic.py, detection.py, alerts.py
│   │   ├── core/         # config.py
│   │   ├── database/     # db.py, alert_repository.py
│   │   ├── ids/          # traffic_generator.py, detection_rules.py, statistical_detector.py, ml_detector.py, alert_engine.py
│   │   └── main.py
│   ├── tests/            # Pytest suite (40 tests)
│   ├── requirements.txt
│   └── requirements-ml.txt
├── frontend/
│   ├── src/
│   │   ├── components/   # OverviewDashboard, AlertsManager, InvestigationPanel, TrafficAnalysisControls, IncidentReportView
│   │   ├── services/     # api.js
│   │   ├── App.jsx
│   │   └── App.test.jsx
│   ├── package.json
│   └── vite.config.js
├── data/                 # synthetic/, raw/, processed/ (local .db excluded from Git)
├── .env.example
├── .gitignore
└── README.md
```

---

## 5. Prerequisites & Setup (Windows PowerShell)

- **Python 3.11+** and **Node.js 18+ / npm**

### Backend Setup & Startup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# Optional ML support:
# pip install -r requirements-ml.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- Interactive API docs (Swagger UI): `http://127.0.0.1:8000/docs`

### Frontend Setup & Startup
```powershell
cd frontend
npm install
npm run dev
```
- Open `http://localhost:5173` in your browser.

### Environment Configuration
See `.env.example` for safe defaults:
- `CORS_ORIGINS` (default: `http://localhost:5173,http://127.0.0.1:5173`)
- `DATABASE_PATH` (default: `./data/ids_simulation.db`)
- `VITE_API_BASE_URL` (default: `http://localhost:8000`)

---

## 6. Detection, Optional ML & Persistence Behavior

### Detection Rules (`backend/app/ids/detection_rules.py`)
- `RULE-001` **Port-Scan-Like Activity**: `>= 5` distinct destination ports from one `source_ip` within the `60s` observation window.
- `RULE-002` **Repeated Connection Attempts**: `>= 5` flows for a `(source_ip, destination_ip)` pair within the `60s` observation window.
- `RULE-003` **Repeated Failed Connections**: `>= 3` flows in `FAILED`, `REJECTED`, `RESET`, or `TIMEOUT` state.
- `RULE-004` **High-Volume Traffic**: `>= 500,000` bytes or `>= 400` packets on a flow.
- `RULE-005` **Suspicious DNS Activity**: `>= 10` DNS flows from one `source_ip` within the `60s` observation window.

### Statistical Anomaly Detection (`backend/app/ids/statistical_detector.py`)
- Uses **Median + MAD** modified z-score (`threshold = 3.5`, `min_samples = 5`) on `total_bytes`, `total_packets`, `average_packet_size`, and `bytes_per_second`.
- Genuinely constant features are skipped; nonconstant distributions with `MAD == 0` use a Mean Absolute Deviation (`mean_ad_fallback`) fallback.

### Risk-Score Severity Ranges (`backend/app/ids/alert_engine.py`)
- `0–19`: Informational | `20–39`: Low | `40–64`: Medium | `65–84`: High | `85–100`: Critical

### SQLite Tables & SOC Workflow (`backend/app/database/`)
- **Tables**: `analysis_runs`, `alerts`, `investigation_notes`.
- **SOC Statuses**: `OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`.
- **Generated vs. Persisted Alert Counts**: Generated alerts refer to findings produced by an individual analysis run, whereas persisted alert totals represent cumulative unique alerts stored in SQLite. Re-ingesting an existing `alert_id` updates `last_seen`, `occurrence_count`, and `evidence` via upsert while preserving existing `status`, `first_seen`, and `investigation_notes`.
- **Baseline Sample Flows**: `GET /api/traffic/summary` returns a fixed 50-flow baseline preview (`Baseline Sample Flows: 50`) independent of custom analysis run sizes.

### Key API Endpoints
- `GET /api/health` — Backend health check
- `GET /api/traffic/summary`, `POST /api/traffic/generate` — Synthetic traffic summary and generation
- `POST /api/detection/analyze` — Rule-based + statistical detection
- `POST /api/alerts/analyze` — Detection + optional ML + risk-scored alert persistence
- `GET /api/alerts`, `GET /api/alerts/summary`, `GET /api/alerts/{alert_id}` — Alert retrieval, filtering, pagination, and summary
- `PATCH /api/alerts/{alert_id}/status`, `POST /api/alerts/{alert_id}/notes` — SOC status updates and investigation notes

---

## 7. Running Tests

### Backend (Pytest)
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

### Frontend (Vitest & Production Build)
```powershell
cd frontend
npm test
npm run build
```

---

## 8. Known Limitations & Future Improvements

- **Limitations**: Local single-user educational simulation (no authentication/RBAC, no live packet capture, SQLite single-writer concurrency).
- **Future Improvements**: Multi-user authentication, PCAP replay import, additional ML models, and configurable dashboard thresholds.
