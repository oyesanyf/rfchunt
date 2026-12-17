"""SQLite WAL configuration and crash-safe atomic file writer utilities.

Provides:
- `configure_sqlite_wal(conn, *, is_memory=False, busy_timeout_ms=30000)`
- `open_sqlite_wal(path, *, timeout=30.0, busy_timeout_ms=30000, check_same_thread=False)`
- `atomic_write_text(path, content, *, encoding="utf-8")`
- `atomic_write_json(path, data, *, indent=2, **json_kwargs)`
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import random
import sqlite3
import tempfile
import time
from typing import Any, Optional, Union

_WAL_RETRY_ATTEMPTS: int = 5
_REPLACE_RETRY_ATTEMPTS: int = 8


def _is_transient_sqlite_lock(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def configure_sqlite_wal(
    conn: sqlite3.Connection,
    *,
    is_memory: bool = False,
    busy_timeout_ms: int = 30000,
) -> sqlite3.Connection:
    """Applies WAL mode (when disk-backed), synchronous=NORMAL, busy_timeout, and temp_store=MEMORY."""
    timeout_ms = max(0, int(busy_timeout_ms))
    pragmas = []
    if not is_memory:
        pragmas.append("PRAGMA journal_mode=WAL;")
    pragmas.extend(
        [
            "PRAGMA synchronous=NORMAL;",
            f"PRAGMA busy_timeout={timeout_ms};",
            "PRAGMA temp_store=MEMORY;",
        ]
    )

    last_exc: Optional[sqlite3.OperationalError] = None  # type: ignore[name-defined]
    for attempt in range(_WAL_RETRY_ATTEMPTS):
        try:
            for stmt in pragmas:
                conn.execute(stmt)
            return conn
        except sqlite3.OperationalError as exc:
            last_exc = exc
            if not _is_transient_sqlite_lock(exc) or attempt >= (_WAL_RETRY_ATTEMPTS - 1):
                raise
            time.sleep(0.02 * (2 ** attempt) + random.uniform(0.0, 0.02))

    if last_exc is not None:
        raise last_exc
    return conn


def open_sqlite_wal(
    path: Union[str, os.PathLike[str]],
    *,
    timeout: float = 30.0,
    busy_timeout_ms: int = 30000,
    check_same_thread: bool = False,
) -> sqlite3.Connection:
    """Opens a SQLite connection and configures WAL + busy_timeout with transient-lock retries."""
    raw_path = os.fspath(path)
    low = raw_path.lower()
    is_uri = raw_path.startswith("file:")
    is_memory = (raw_path == ":memory:") or (is_uri and "mode=memory" in low)

    if not is_memory and not is_uri:
        Path(raw_path).parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(
        raw_path,
        timeout=timeout,
        check_same_thread=check_same_thread,
        uri=is_uri,
    )
    try:
        return configure_sqlite_wal(
            conn,
            is_memory=is_memory,
            busy_timeout_ms=busy_timeout_ms,
        )
    except Exception:
        conn.close()
        raise


def atomic_write_text(
    path: Union[str, os.PathLike[str]],
    content: str,
    *,
    encoding: str = "utf-8",
) -> None:
    """Atomically writes text via same-dir temp file + fsync + Windows-safe os.replace retries."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    tmp_path: str = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding=encoding,
            dir=str(target.parent),
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = fh.name
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())

        for attempt in range(_REPLACE_RETRY_ATTEMPTS):
            try:
                os.replace(tmp_path, target)
                tmp_path = ""
                return
            except OSError as exc:
                winerr = getattr(exc, "winerror", None)
                is_transient = isinstance(exc, PermissionError) or winerr in (5, 32)
                if not is_transient or attempt >= (_REPLACE_RETRY_ATTEMPTS - 1):
                    raise
                time.sleep(0.01 * (attempt + 1) + random.uniform(0.0, 0.01))
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def atomic_write_json(
    path: Union[str, os.PathLike[str]],
    data: Any,
    *,
    indent: int = 2,
    **json_kwargs: Any,
) -> None:
    """Serializes `data` as JSON and writes it atomically via `atomic_write_text`."""
    serialized = json.dumps(data, indent=indent, **json_kwargs)
    atomic_write_text(path, serialized, encoding="utf-8")


__all__ = [
    "atomic_write_json",
    "atomic_write_text",
    "configure_sqlite_wal",
    "open_sqlite_wal",
]
