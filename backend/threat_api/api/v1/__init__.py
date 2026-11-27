"""Version 1 of the API, mounted under /api/v1."""

from fastapi import APIRouter

from . import admin, alerts, auth, dashboard, detections, health, models, readiness, runs

router = APIRouter()
router.include_router(health.router)
router.include_router(auth.router)
router.include_router(readiness.router)
router.include_router(models.router)
router.include_router(detections.router)
router.include_router(runs.router)
router.include_router(alerts.router)
router.include_router(dashboard.router)
router.include_router(admin.router)
