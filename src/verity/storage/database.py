"""SQLite connection lifecycle, pragmas, explicit transactions, and busy retry."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
import random
import sqlite3
import time
from typing import TypeVar

from verity.storage.models import StorageError

_T = TypeVar("_T")

DEFAULT_BUSY_TIMEOUT_MS = 5000
DEFAULT_MAX_BUSY_RETRIES = 4


def _is_busy_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def open_connection(
    db_path: Path,
    *,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    read_only: bool = False,
) -> sqlite3.Connection:
    """Open a new SQLite connection configured for foreign keys, WAL, and bounded busy timeout."""
    resolved = db_path.expanduser().resolve()
    if not read_only:
        resolved.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(resolved),
            timeout=busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
    else:
        if not resolved.exists():
            raise StorageError(f"SQLite database does not exist: {resolved}")
        conn = sqlite3.connect(
            f"{resolved.as_uri()}?mode=ro",
            uri=True,
            timeout=busy_timeout_ms / 1000.0,
            isolation_level=None,
        )

    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
        if not read_only:
            attempt = 0
            while True:
                try:
                    mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
                    current_mode = str(mode_row[0]).lower() if mode_row is not None else ""
                    if current_mode != "wal":
                        conn.execute("PRAGMA journal_mode = WAL;")
                    conn.execute("PRAGMA synchronous = NORMAL;")
                    break
                except sqlite3.OperationalError as exc:
                    if not _is_busy_error(exc) or attempt >= DEFAULT_MAX_BUSY_RETRIES:
                        raise
                    attempt += 1
                    time.sleep(0.02 * attempt + random.uniform(0.0, 0.02))
    except sqlite3.Error as exc:
        conn.close()
        raise StorageError(f"Failed to configure SQLite connection for {resolved}: {exc}") from exc
    except Exception:
        conn.close()
        raise
    return conn


@contextmanager
def write_transaction(
    db_path: Path,
    *,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    max_retries: int = DEFAULT_MAX_BUSY_RETRIES,
) -> Iterator[sqlite3.Connection]:
    """Execute an explicit BEGIN IMMEDIATE transaction with pre-begin busy retries."""
    conn = open_connection(db_path, busy_timeout_ms=busy_timeout_ms, read_only=False)
    try:
        attempt = 0
        while True:
            try:
                conn.execute("BEGIN IMMEDIATE;")
                break
            except sqlite3.OperationalError as exc:
                if not _is_busy_error(exc) or attempt >= max_retries:
                    raise StorageError(f"Failed to acquire SQLite write lock: {exc}") from exc
                attempt += 1
                time.sleep(0.02 * attempt + random.uniform(0.0, 0.02))

        try:
            yield conn
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        else:
            if conn.in_transaction:
                conn.execute("COMMIT;")
    finally:
        conn.close()


def run_with_write_retry(
    fn: Callable[[], _T],
    *,
    max_retries: int = DEFAULT_MAX_BUSY_RETRIES,
) -> _T:
    """Retry a complete idempotent write operation only if SQLite reported pre-commit busy."""
    attempt = 0
    while True:
        try:
            return fn()
        except sqlite3.OperationalError as exc:
            if not _is_busy_error(exc) or attempt >= max_retries:
                raise StorageError(f"SQLite operational failure: {exc}") from exc
            attempt += 1
            time.sleep(0.02 * attempt + random.uniform(0.0, 0.02))
