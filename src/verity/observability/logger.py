"""Structured JSON logging and operational state observability for VERITY."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import sys
from typing import Any

import orjson

from verity.storage.models import OperationalMetricsSnapshot
from verity.storage.repository import AuditRepository


class _LiveStderrHandler(logging.Handler):
    """Writes structured JSON records to current sys.stderr without holding closed capture refs."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            sys.stderr.write(msg + "\n")
        except Exception:
            pass


def get_structured_logger(name: str = "verity.operations") -> logging.Logger:
    """Return a non-propagating structured JSON logger."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = _LiveStderrHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def emit_structured_event(
    logger: logging.Logger,
    *,
    event: str,
    level: int = logging.INFO,
    **fields: Any,
) -> dict[str, Any]:
    """Emit and return one canonical JSON structured operational log record."""
    payload: dict[str, Any] = {
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **fields,
    }
    logger.log(level, orjson.dumps(payload).decode("utf-8"))
    return payload


def collect_operational_metrics(
    repo: AuditRepository,
    *,
    worker_id: str | None = None,
    verify_integrity: bool = True,
) -> OperationalMetricsSnapshot:
    """Read live operational health snapshot strictly from persisted SQLite tables."""
    return repo.get_operational_metrics(
        worker_id=worker_id,
        verify_integrity=verify_integrity,
    )
