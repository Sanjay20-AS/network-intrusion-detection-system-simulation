import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR.parent / "data"

APP_NAME = "Network IDS Simulation API"
APP_VERSION = "0.1.0"

# CORS origins for local Vite development server
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
    ).split(",")
    if origin.strip()
]

# Prepared SQLite database location for future phases
DATABASE_PATH = Path(
    os.getenv("DATABASE_PATH", str(DATA_DIR / "ids_simulation.db"))
)
DATABASE_URL = f"sqlite:///{DATABASE_PATH.as_posix()}"
