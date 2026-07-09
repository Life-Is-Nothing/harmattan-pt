"""Async job manager."""
from __future__ import annotations

import inspect
import threading
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Optional

from core.config import MAX_JOBS
from core.logging_setup import get_logger

log = get_logger("hpt.jobs")


class JobStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    ERROR = "error"
    CANCELLED = "cancelled"


@dataclass
class Job:
    id: str
    kind: str
    engagement_id: Optional[int] = None
    status: JobStatus = JobStatus.PENDING
    progress: int = 0
    message: str = ""
    result: Any = None
    error: Optional[str] = None
    created: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    started: Optional[str] = None
    finished: Optional[str] = None
    _cancel: threading.Event = field(default_factory=threading.Event, repr=False)

    def cancel(self) -> None:
        self._cancel.set()
        if self.status in (JobStatus.PENDING, JobStatus.RUNNING):
            self.status = JobStatus.CANCELLED
            self.message = "Annulé"
            self.finished = datetime.now().isoformat(timespec="seconds")

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def to_dict(self, include_result: bool = True) -> dict:
        d = {
            "id": self.id,
            "kind": self.kind,
            "engagement_id": self.engagement_id,
            "status": self.status.value,
            "progress": self.progress,
            "message": self.message,
            "error": self.error,
            "created": self.created,
            "started": self.started,
            "finished": self.finished,
        }
        if include_result and self.status == JobStatus.DONE:
            d["result"] = self.result
        return d


class JobManager:
    def __init__(self, max_workers: int = MAX_JOBS):
        self._jobs: dict[str, Job] = {}
        self._lock = threading.RLock()
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="hpt-job")

    def submit(self, kind: str, fn: Callable, *args, engagement_id=None, message="En file…", **kwargs) -> Job:
        job = Job(id=uuid.uuid4().hex[:12], kind=kind, engagement_id=engagement_id, message=message)
        with self._lock:
            self._jobs[job.id] = job
            self._trim()
        self._pool.submit(self._run, job, fn, args, kwargs)
        log.info("Job %s kind=%s eng=%s", job.id, kind, engagement_id)
        return job

    def _run(self, job: Job, fn: Callable, args: tuple, kwargs: dict) -> None:
        if job.cancelled:
            return
        job.status = JobStatus.RUNNING
        job.started = datetime.now().isoformat(timespec="seconds")
        job.message = "En cours…"
        job.progress = 5

        def progress(pct: int, msg: str = "") -> None:
            if job.cancelled:
                raise RuntimeError("cancelled")
            job.progress = max(0, min(100, int(pct)))
            if msg:
                job.message = msg

        try:
            if "progress" in inspect.signature(fn).parameters:
                kwargs = {**kwargs, "progress": progress}
            result = fn(*args, **kwargs)
            if job.cancelled:
                return
            job.result = result
            job.status = JobStatus.DONE
            job.progress = 100
            job.message = "Terminé"
            job.finished = datetime.now().isoformat(timespec="seconds")
        except Exception as e:
            if str(e) == "cancelled" or job.cancelled:
                job.status = JobStatus.CANCELLED
                job.message = "Annulé"
            else:
                job.status = JobStatus.ERROR
                job.error = str(e)
                job.message = "Erreur"
                log.error("Job %s failed: %s\n%s", job.id, e, traceback.format_exc())
            job.finished = datetime.now().isoformat(timespec="seconds")

    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def list_jobs(self, limit: int = 30, engagement_id=None) -> list[dict]:
        with self._lock:
            jobs = list(self._jobs.values())
            if engagement_id is not None:
                jobs = [j for j in jobs if j.engagement_id == engagement_id]
            jobs.sort(key=lambda j: j.created, reverse=True)
            return [j.to_dict(include_result=False) for j in jobs[:limit]]

    def cancel(self, job_id: str) -> bool:
        job = self.get(job_id)
        if not job:
            return False
        job.cancel()
        return True

    def _trim(self) -> None:
        if len(self._jobs) <= 80:
            return
        finished = [j for j in self._jobs.values() if j.status.value in ("done", "error", "cancelled")]
        finished.sort(key=lambda j: j.finished or j.created)
        while len(self._jobs) > 80 and finished:
            self._jobs.pop(finished.pop(0).id, None)


manager = JobManager()
