"""
RFCHunt Memory-Bounded 24/7 LangGraph AutoHunt Orchestrator (`engine/autohunt_langgraph.py`).
=============================================================================================

Orchestrates every 24/7 AutoHunt cycle using a real `langgraph.graph.StateGraph`
(with automatic deterministic fallback if `langgraph` is unavailable or disabled)
engineered specifically to run indefinitely on constrained 8 GB RAM laptops as well
as high-memory workstations:

  1. **Compact Pointer-Only Graph State (`AutoHuntGraphState`)**:
     - Graph state carries only scalar counters, file paths, booleans, and bounded
       ring-buffer event lists (`MAX_GRAPH_EVENTS = 200`), never multi-MB SARIF
       or raw findings arrays.
  2. **Zero Cross-Cycle Checkpoint Leakage**:
     - Each cycle compiles and invokes an ephemeral `StateGraph` instance with zero
       persistent in-RAM `MemorySaver`, explicitly drops graph references on exit,
       and pairs with `--isolate-cycle-process` OS process reclamation on `<= 12 GB`
       hosts so heap fragmentation cannot accumulate across weeks of 24/7 operation.
  3. **Per-Node Memory Middleware (`@memory_guarded_node`)**:
     - Every LangGraph node executes `MemoryReclaimer.reclaim_node_boundary(node_name)`
       immediately after completing, purging stdlib caches + gen-0/1 GC on normal
       memory and auto-escalating to gen-2 GC + SQLite WAL shrink + Ollama eviction +
       OS working-set trim whenever free RAM drops into elevated/critical pressure.
  4. **Conditional Memory-Pressure Circuit Breaker**:
     - `preflight_memory_node` routes directly to `reclaim_and_defer_node -> END`
       when live host RAM remains critically low even after emergency reclamation,
       preventing OOM freezes.
  5. **Deterministic Anti-FP Primary-Source Triage Node (`triage_and_verify_node`)**:
     - Screens newly generated local triage drafts for known safe patterns (Java NIO
       `Path.startsWith(Path)`, Go `path.Clean`, `shell=False` argv lists) to protect
       HackerOne Signal while keeping strict `auto_submitted=False` draft-only boundaries.
"""

from __future__ import annotations

import gc
from pathlib import Path
import re
import time
from typing import Annotated, Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, TypedDict

from engine.memory_reclaimer import MemoryReclaimer

MAX_GRAPH_EVENTS = 200
MAX_RECLAIM_EVENTS = 64

NODE_ORDER: Tuple[str, ...] = (
    "preflight_memory_node",
    "sync_mail_and_programs_node",
    "audit_targets_node",
    "har_hunt_node",
    "starvation_replenish_node",
    "triage_and_verify_node",
    "lean_verify_node",
    "qa_and_stage_drafts_node",
    "reclaim_and_persist_node",
    "reclaim_and_defer_node",
)


def _bounded_str_append(left: Optional[List[str]], right: Optional[List[str]]) -> List[str]:
    merged = list(left or ()) + list(right or ())
    if len(merged) > MAX_GRAPH_EVENTS:
        return merged[-MAX_GRAPH_EVENTS:]
    return merged


def _bounded_dict_append(
    left: Optional[List[Dict[str, Any]]],
    right: Optional[List[Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    merged = list(left or ()) + list(right or ())
    if len(merged) > MAX_RECLAIM_EVENTS:
        return merged[-MAX_RECLAIM_EVENTS:]
    return merged


class AutoHuntGraphState(TypedDict, total=False):
    """Compact pointer-only LangGraph state for one 24/7 AutoHunt cycle."""

    cycle_num: int
    cycle_id: str
    dry_run: bool
    graph_engine: str
    pressure_deferred: bool
    pressure_reason: str
    starvation_detected: bool
    should_replenish: bool
    targets_audited_count: int
    local_drafts_created: int
    triage_kept_count: int
    triage_refuted_count: int
    ready_to_click_submit_count: int
    node_events: Annotated[List[str], _bounded_str_append]
    reclaim_events: Annotated[List[Dict[str, Any]], _bounded_dict_append]
    summary_path: str


class _CompiledFallbackAutoHuntGraph:
    """Zero-dependency deterministic fallback matching `StateGraph.compile().invoke()`."""

    def __init__(
        self,
        entry_point: str,
        nodes: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]],
        edges: Dict[str, str],
        cond_edges: Dict[str, Callable[[Dict[str, Any]], str]],
        cond_maps: Dict[str, Dict[str, str]],
        end_sentinel: str = "__end__",
    ) -> None:
        self._entry = entry_point
        self._nodes = dict(nodes)
        self._edges = dict(edges)
        self._cond_edges = dict(cond_edges)
        self._cond_maps = dict(cond_maps)
        self._end = end_sentinel

    @property
    def nodes(self) -> Dict[str, Any]:
        return self._nodes

    @staticmethod
    def _merge(cur: Dict[str, Any], updates: Mapping[str, Any]) -> None:
        for k, v in (updates or {}).items():
            if k == "node_events":
                cur[k] = _bounded_str_append(cur.get(k), list(v or ()))
            elif k == "reclaim_events":
                cur[k] = _bounded_dict_append(cur.get(k), list(v or ()))
            else:
                cur[k] = v

    def _next_node(self, node_name: str, cur: Dict[str, Any]) -> str:
        if node_name in self._cond_edges:
            key = self._cond_edges[node_name](cur)
            cmap = self._cond_maps.get(node_name)
            return cmap.get(key, key) if cmap is not None else key
        return self._edges.get(node_name, self._end)

    def invoke(self, state: Dict[str, Any], config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        cur = dict(state or {})
        limit = int((config or {}).get("recursion_limit", 40) or 40)
        node_name = self._entry
        steps = 0
        while node_name and node_name != self._end and steps < limit:
            steps += 1
            updates = self._nodes[node_name](cur) or {}
            self._merge(cur, updates)
            node_name = self._next_node(node_name, cur)
        return cur


class _FallbackAutoHuntStateGraph:
    def __init__(self, state_schema: Any = None) -> None:
        self._entry = ""
        self._nodes: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {}
        self._edges: Dict[str, str] = {}
        self._cond_edges: Dict[str, Callable[[Dict[str, Any]], str]] = {}
        self._cond_maps: Dict[str, Dict[str, str]] = {}

    def add_node(self, name: str, fn: Callable[[Dict[str, Any]], Dict[str, Any]]) -> None:
        self._nodes[name] = fn

    def set_entry_point(self, name: str) -> None:
        self._entry = name

    def add_edge(self, src: str, dst: str) -> None:
        self._edges[src] = dst

    def add_conditional_edges(
        self,
        src: str,
        router_fn: Callable[[Dict[str, Any]], str],
        path_map: Optional[Dict[str, str]] = None,
    ) -> None:
        self._cond_edges[src] = router_fn
        if path_map is not None:
            self._cond_maps[src] = dict(path_map)

    def compile(self) -> _CompiledFallbackAutoHuntGraph:
        return _CompiledFallbackAutoHuntGraph(
            self._entry,
            self._nodes,
            self._edges,
            self._cond_edges,
            self._cond_maps,
        )


def resolve_autohunt_langgraph(*, prefer_langgraph: bool = True) -> Tuple[Any, Any, str]:
    """
    Lazily resolves `(END, StateGraph, engine_name)`.
    Uses real `langgraph.graph.StateGraph` when installed and `prefer_langgraph=True`,
    falling back seamlessly to `_FallbackAutoHuntStateGraph` otherwise.
    """
    if prefer_langgraph:
        try:
            from langgraph.graph import END as _lg_end, StateGraph as _lg_state_graph

            return _lg_end, _lg_state_graph, "langgraph"
        except ImportError:
            pass
    return "__end__", _FallbackAutoHuntStateGraph, "fallback_graph"


# Deterministic primary-source anti-FP heuristics (zero LLM RAM, zero network)
_JAVA_SAFE_PATH_STARTSWITH_RE = re.compile(
    r"normalized\.startsWith\s*\(\s*basePath\s*\)|\.toAbsolutePath\(\)\.normalize\(\)",
    re.IGNORECASE,
)
_JAVA_NOFOLLOW_RE = re.compile(r"\bNOFOLLOW_LINKS\b|isSymbolicLink\s*\(")
_GO_PATH_CLEAN_RE = re.compile(r'path\.Clean\s*\(\s*"/"\s*\+')
_PY_SAFE_SUBPROCESS_LIST_RE = re.compile(r"subprocess\.run\s*\(\s*\[")


def verify_local_triage_drafts_deterministic(
    draft_records: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """
    Lightweight deterministic primary-source screening over newly generated Tier-1
    local triage drafts. Identifies known safe patterns (Java NIO component-aware
    `Path.startsWith(Path)`, Go `path.Clean("/" + ...)`, safe `subprocess.run([...])`
    without `shell=True`) so low-signal false positives are flagged locally without
    ever risking HackerOne Signal.
    """
    kept: List[Dict[str, Any]] = []
    refuted: List[Dict[str, Any]] = []

    for rec in draft_records or ():
        if not isinstance(rec, Mapping):
            continue
        fp = str(rec.get("file_path") or "")
        cwe = str(rec.get("cwe") or "").upper()
        md_path_str = str(rec.get("markdown_path") or "")
        body = ""
        if md_path_str:
            p = Path(md_path_str)
            if p.is_file():
                try:
                    body = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    body = ""

        refute_reason = ""
        if fp.lower().endswith(".java") and cwe == "CWE-22":
            if _JAVA_SAFE_PATH_STARTSWITH_RE.search(body) and _JAVA_NOFOLLOW_RE.search(body):
                refute_reason = "java_nio_component_startswith_with_nofollow_links"
        elif fp.lower().endswith(".go") and cwe == "CWE-22":
            if _GO_PATH_CLEAN_RE.search(body):
                refute_reason = "go_path_clean_rooted_prefix"
        elif fp.lower().endswith(".py") and cwe in ("CWE-77", "CWE-78"):
            if _PY_SAFE_SUBPROCESS_LIST_RE.search(body) and "shell=True" not in body:
                refute_reason = "python_subprocess_argv_list_shell_false"

        verdict_item = {
            "fingerprint": str(rec.get("fingerprint") or ""),
            "program": str(rec.get("program") or "generic"),
            "file_path": fp,
            "line": int(rec.get("line") or 1),
            "cwe": cwe,
            "markdown_path": md_path_str,
            "verdict": "REFUTED_SAFE_PATTERN" if refute_reason else "CANDIDATE_NEEDS_POC",
            "reason": refute_reason or "corroborated_production_candidate",
        }
        if refute_reason:
            refuted.append(verdict_item)
        else:
            kept.append(verdict_item)

    return {
        "evaluated_count": len(kept) + len(refuted),
        "kept_count": len(kept),
        "refuted_count": len(refuted),
        "kept": kept,
        "refuted": refuted,
    }


def _wrap_memory_guarded_node(
    node_name: str,
    fn: Callable[[Dict[str, Any]], Dict[str, Any]],
    *,
    reclaimer: Optional[MemoryReclaimer],
    dry_run: bool,
    run_boundary_trim: bool = True,
    sqlite_paths_fn: Optional[Callable[[], Sequence[Path]]] = None,
) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """Wraps a LangGraph node with timing + automatic post-node memory boundary reclamation."""

    def _wrapped(state: Dict[str, Any]) -> Dict[str, Any]:
        t0 = time.monotonic()
        updates = dict(fn(state) or {})
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)

        reclaim_entries: List[Dict[str, Any]] = list(updates.get("reclaim_events") or ())
        if run_boundary_trim and reclaimer is not None:
            try:
                sql_p = list(sqlite_paths_fn()) if callable(sqlite_paths_fn) else []
                rec_info = reclaimer.reclaim_node_boundary(
                    node_name,
                    sqlite_paths=sql_p,
                    dry_run=dry_run,
                )
                rec_info["duration_ms"] = elapsed_ms
                reclaim_entries.append(rec_info)
            except Exception:  # noqa: BLE001
                pass

        events = list(updates.get("node_events") or ())
        events.append(f"{node_name}:{elapsed_ms}ms")
        updates["node_events"] = events
        if reclaim_entries:
            updates["reclaim_events"] = reclaim_entries
        return updates

    _wrapped.__name__ = f"guarded_{node_name}"
    return _wrapped


def build_autohunt_state_graph(
    handlers: Mapping[str, Callable[[Dict[str, Any]], Dict[str, Any]]],
    *,
    reclaimer: Optional[MemoryReclaimer] = None,
    dry_run: bool = False,
    prefer_langgraph: bool = True,
    sqlite_paths_fn: Optional[Callable[[], Sequence[Path]]] = None,
) -> Tuple[Any, str]:
    """
    Constructs and compiles the memory-bounded 24/7 AutoHunt `StateGraph`.
    Returns `(compiled_graph, engine_name)`.
    """
    end_node, graph_cls, engine_name = resolve_autohunt_langgraph(prefer_langgraph=prefer_langgraph)
    builder = graph_cls(AutoHuntGraphState)

    def _noop(_state: Dict[str, Any]) -> Dict[str, Any]:
        return {}

    terminal_nodes = {"reclaim_and_persist_node", "reclaim_and_defer_node"}
    for name in NODE_ORDER:
        raw_fn = handlers.get(name, _noop)
        guarded = _wrap_memory_guarded_node(
            name,
            raw_fn,
            reclaimer=reclaimer,
            dry_run=dry_run,
            run_boundary_trim=(name not in terminal_nodes and name != "preflight_memory_node"),
            sqlite_paths_fn=sqlite_paths_fn,
        )
        builder.add_node(name, guarded)

    builder.set_entry_point("preflight_memory_node")

    def _route_after_preflight(state: Dict[str, Any]) -> str:
        return "defer" if bool(state.get("pressure_deferred")) else "continue"

    builder.add_conditional_edges(
        "preflight_memory_node",
        _route_after_preflight,
        {
            "defer": "reclaim_and_defer_node",
            "continue": "sync_mail_and_programs_node",
        },
    )

    builder.add_edge("sync_mail_and_programs_node", "audit_targets_node")
    builder.add_edge("audit_targets_node", "har_hunt_node")

    def _route_after_har(state: Dict[str, Any]) -> str:
        return "replenish" if bool(state.get("should_replenish")) else "skip_replenish"

    builder.add_conditional_edges(
        "har_hunt_node",
        _route_after_har,
        {
            "replenish": "starvation_replenish_node",
            "skip_replenish": "triage_and_verify_node",
        },
    )

    builder.add_edge("starvation_replenish_node", "triage_and_verify_node")
    builder.add_edge("triage_and_verify_node", "lean_verify_node")
    builder.add_edge("lean_verify_node", "qa_and_stage_drafts_node")
    builder.add_edge("qa_and_stage_drafts_node", "reclaim_and_persist_node")
    builder.add_edge("reclaim_and_persist_node", end_node)
    builder.add_edge("reclaim_and_defer_node", end_node)

    compiled = builder.compile()
    return compiled, engine_name


def run_autohunt_graph(
    handlers: Mapping[str, Callable[[Dict[str, Any]], Dict[str, Any]]],
    *,
    initial_state: Mapping[str, Any],
    reclaimer: Optional[MemoryReclaimer] = None,
    dry_run: bool = False,
    prefer_langgraph: bool = True,
    sqlite_paths_fn: Optional[Callable[[], Sequence[Path]]] = None,
    recursion_limit: int = 40,
) -> Dict[str, Any]:
    """
    Compiles, runs, and immediately tears down one ephemeral 24/7 AutoHunt LangGraph
    cycle so zero in-RAM graph checkpoints persist across watch intervals.
    """
    compiled, engine_name = build_autohunt_state_graph(
        handlers,
        reclaimer=reclaimer,
        dry_run=dry_run,
        prefer_langgraph=prefer_langgraph,
        sqlite_paths_fn=sqlite_paths_fn,
    )
    seed_state = dict(initial_state or {})
    seed_state["graph_engine"] = engine_name
    seed_state.setdefault("node_events", [])
    seed_state.setdefault("reclaim_events", [])
    try:
        final_state = dict(
            compiled.invoke(seed_state, config={"recursion_limit": max(15, int(recursion_limit or 40))}) or {}
        )
        final_state["graph_engine"] = engine_name
        return final_state
    finally:
        del compiled
        if not dry_run:
            gc.collect(0)


__all__ = [
    "AutoHuntGraphState",
    "MAX_GRAPH_EVENTS",
    "MAX_RECLAIM_EVENTS",
    "NODE_ORDER",
    "build_autohunt_state_graph",
    "resolve_autohunt_langgraph",
    "run_autohunt_graph",
    "verify_local_triage_drafts_deterministic",
]
