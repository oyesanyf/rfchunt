"""
Process-wide reentrant lock serializing ``z3-solver`` (``libz3``) calls across threads.

``libz3`` shares mutable global state across its default context (and global
allocator structures), so concurrent ``ThreadPoolExecutor`` invocations on Linux
can trigger C++ heap corruption / ``SIGSEGV`` (-11) without serialization.
"""

from __future__ import annotations

import functools
import threading
from collections.abc import Callable
from typing import Any, TypeVar

_F = TypeVar("_F", bound=Callable[..., Any])

Z3_SOLVER_LOCK: threading.RLock = threading.RLock()


def with_z3_lock(fn: _F) -> _F:
    """Decorator serializing execution of ``fn`` under ``Z3_SOLVER_LOCK``."""

    @functools.wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        with Z3_SOLVER_LOCK:
            return fn(*args, **kwargs)

    return _wrapped  # type: ignore[return-value]


__all__ = ["Z3_SOLVER_LOCK", "with_z3_lock"]
