"""Aggregate API v1 router for FakeGuard."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1 import admin, auth, communications, documents, jobs, ml, notifications, recruiters, reports

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(jobs.router)
api_router.include_router(documents.router)
api_router.include_router(recruiters.router)
api_router.include_router(communications.router)
api_router.include_router(reports.router)
api_router.include_router(ml.router)
api_router.include_router(notifications.router)
api_router.include_router(admin.router)
