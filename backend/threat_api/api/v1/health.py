"""Liveness endpoint. Reveals nothing about the system beyond "the process answers"."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"]


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Return ``{"status": "ok"}`` while the process is serving requests."""
    return HealthResponse(status="ok")
