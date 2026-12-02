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
