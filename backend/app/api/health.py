from fastapi import APIRouter

from app.core.config import APP_NAME, APP_VERSION

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check() -> dict[str, str]:
    """Return basic service health status."""
    return {
        "status": "ok",
        "service": APP_NAME,
        "version": APP_VERSION,
    }
