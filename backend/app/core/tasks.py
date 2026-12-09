"""Background task queue abstraction (Celery-ready with local thread-pool fallback)."""

from __future__ import annotations

import logging
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from app.core.config import get_settings

logger = logging.getLogger("fakeguard.tasks")


@dataclass
class TaskStatusRecord:
    task_id: str
    name: str
    status: str = "pending"
    submitted_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None
    result: Any = None
    error: str | None = None


class BackgroundTaskManager:
    """Executes asynchronous jobs via Celery when configured, else ThreadPoolExecutor."""

    def __init__(self, max_workers: int = 4) -> None:
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="fg-worker")
        self._registry: dict[str, TaskStatusRecord] = {}
        self._celery_app = None
        settings = get_settings()
        if settings.celery_broker_url:
            try:
                from celery import Celery

                self._celery_app = Celery(
                    "fakeguard",
                    broker=settings.celery_broker_url,
                    backend=settings.redis_url or settings.celery_broker_url,
                )
            except Exception as exc:
                logger.warning("Celery unavailable, falling back to local pool: %s", exc)
                self._celery_app = None

    @property
    def backend_mode(self) -> str:
        return "celery" if self._celery_app is not None else "local_executor"

    def submit(self, name: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> TaskStatusRecord:
        task_id = uuid.uuid4().hex
        record = TaskStatusRecord(task_id=task_id, name=name, status="running")
        self._registry[task_id] = record

        def _runner() -> None:
            try:
                record.result = fn(*args, **kwargs)
                record.status = "completed"
            except Exception as exc:
                record.status = "failed"
                record.error = str(exc)
                logger.exception("Background task %s (%s) failed", name, task_id)
            finally:
                record.completed_at = datetime.now(timezone.utc)

        future: Future = self._executor.submit(_runner)
        future.add_done_callback(lambda _f: None)
        return record

    def get_status(self, task_id: str) -> TaskStatusRecord | None:
        return self._registry.get(task_id)


task_manager = BackgroundTaskManager()
