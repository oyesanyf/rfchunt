"""
Top-level `rfchunt` package shim (`rfchunt.py`).

Because the repository root already contains the tracked `./rfchunt` bash CLI
launcher file, Windows NTFS cannot host an `rfchunt/` directory alongside it.
Defining `__path__` here turns `rfchunt` into a Python package pointing at
`engine/` so `import rfchunt.bench_plugin` and `from rfchunt.bench_plugin import RFCHuntDefense`
resolve cleanly without touching `./rfchunt`.
"""

from __future__ import annotations

import importlib
from pathlib import Path
import sys
from typing import Any


__path__ = [str(Path(__file__).resolve().parent / "engine")]

_bench_plugin = sys.modules.get("engine.bench_plugin") or importlib.import_module(
    "engine.bench_plugin"
)
sys.modules["rfchunt.bench_plugin"] = _bench_plugin
bench_plugin = _bench_plugin


def __getattr__(name: str) -> Any:
    if name == "bench_plugin":
        mod = sys.modules.get("engine.bench_plugin") or importlib.import_module(
            "engine.bench_plugin"
        )
        sys.modules["rfchunt.bench_plugin"] = mod
        return mod
    raise AttributeError(f"module 'rfchunt' has no attribute {name!r}")


__all__ = ["bench_plugin"]
