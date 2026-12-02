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
.\.venv\Scripts\python.exe -m pytest
```

### 2. Frontend (React + Vite)

```powershell
cd frontend
npm install
npm run dev
```

The frontend runs at `http://localhost:5173` and checks `VITE_API_BASE_URL` (defaulting to `http://localhost:8000`).
