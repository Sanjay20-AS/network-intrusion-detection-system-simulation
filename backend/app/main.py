from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.alerts import router as alerts_router
from app.api.detection import router as detection_router
from app.api.health import router as health_router
from app.api.traffic import router as traffic_router
from app.core.config import APP_NAME, APP_VERSION, CORS_ORIGINS
from app.database.db import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description="Backend API for the Network Intrusion Detection System (IDS) Simulation.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health_router, prefix="/api")
app.include_router(traffic_router, prefix="/api")
app.include_router(detection_router, prefix="/api")
app.include_router(alerts_router, prefix="/api")
