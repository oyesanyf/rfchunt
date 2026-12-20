"""
RFC HUNT SWARM: Specification-Driven Autonomous Protocol Research Engine
========================================================================

An autonomous, 12-agent research swarm orchestrated via LangGraph that extracts
normative grammar rules and micro-inspiration from Post-Quantum Cryptography (PQC)
and IETF RFC specifications, synthesizes novel boundary and desynchronization probes via
ModelFusion, executes stateful pipelined canary sequences against live HTTP/TLS endpoints,
and delta-debugs reproducible anomalies.

Inspired by James Kettle (Director of Research, PortSwigger):
  "Can AI Do Novel Security Research?" (PortSwigger Research, October 2026)
  https://portswigger.net/research/can-ai-do-novel-security-research

Core Mechanisms:
  - Micro-inspiration chunking from Post-Quantum (PQC) and IETF RFC specifications
  - ModelFusion multi-model consensus (Protocol Specialist + Boundary Specialist + Reasoning Arbiter)
  - Stateful pipelined canary sequences (Baseline GET -> Candidate Probe -> Canary GET)
  - Metamorphic differential oracles & hierarchical delta-debugging
  - Autonomous discovery cascade & Post-Quantum Cryptography (PQC) standards
"""

import sys
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import argparse
import concurrent.futures
import contextlib
import hashlib
import inspect
import math
import os
from pathlib import Path
import operator
import re
import threading
import time
from typing import Annotated, Any, Dict, List, Optional, Sequence, Tuple, TypedDict

END = "__end__"
StateGraph = None  # Resolved lazily by _resolve_langgraph() to keep CLI startup fast


def _merge_history(left: Optional[List[str]], right: Optional[List[str]]) -> List[str]:
    base = list(left) if isinstance(left, list) else []
    delta = list(right) if isinstance(right, list) else []
    return base + delta


def _resolve_langgraph():
    """Loads `langgraph.graph` lazily when `ProtocolResearchSwarm` builds its graph."""
    try:
        from langgraph.graph import END as _lg_end, StateGraph as _lg_state_graph
        return _lg_end, _lg_state_graph
    except ImportError:
        _fallback_end = "__end__"

        class _CompiledFallbackGraph:
            def __init__(self, entry_point, nodes, edges, cond_edges, cond_maps=None):
                self._entry = entry_point
                self._nodes = nodes
                self._edges = edges
                self._cond_edges = cond_edges
                self._cond_maps = cond_maps or {}

            @property
            def nodes(self):
                return self._nodes

            @staticmethod
            def _merge_updates(cur: dict, updates: dict) -> None:
                for k, v in (updates or {}).items():
                    if k == "history":
                        cur["history"] = _merge_history(cur.get("history"), v)
                    else:
                        cur[k] = v

            def _next_node(self, node_name: str, cur: dict) -> str:
                if node_name in self._cond_edges:
                    route_key = self._cond_edges[node_name](cur)
                    cond_map = self._cond_maps.get(node_name)
                    if cond_map is not None:
                        return cond_map.get(route_key, route_key)
                    return route_key
                return self._edges.get(node_name, _fallback_end)

            def invoke(self, state: dict, config: Optional[dict] = None) -> dict:
                cur = dict(state)
                if "history" in cur and not isinstance(cur.get("history"), list):
                    cur["history"] = []
                recursion_limit = (config or {}).get("recursion_limit", 500)
                node_name = self._entry
                steps = 0
                while node_name and node_name != _fallback_end and steps < recursion_limit:
                    steps += 1
                    fn = self._nodes[node_name]
                    updates = fn(cur) or {}
                    self._merge_updates(cur, updates)
                    node_name = self._next_node(node_name, cur)
                return cur

            def stream(self, state: dict, config: Optional[dict] = None):
                cur = dict(state)
                if "history" in cur and not isinstance(cur.get("history"), list):
                    cur["history"] = []
                recursion_limit = (config or {}).get("recursion_limit", 500)
                node_name = self._entry
                steps = 0
                while node_name and node_name != _fallback_end and steps < recursion_limit:
                    steps += 1
                    fn = self._nodes[node_name]
                    updates = fn(cur) or {}
                    self._merge_updates(cur, updates)
                    yield {node_name: updates}
                    node_name = self._next_node(node_name, cur)

        class _FallbackStateGraph:
            def __init__(self, state_schema=None):
                self._entry = None
                self._nodes = {}
                self._edges = {}
                self._cond_edges = {}
                self._cond_maps = {}

            def add_node(self, name: str, fn):
                self._nodes[name] = fn

            def set_entry_point(self, name: str):
                self._entry = name

            def add_edge(self, src: str, dst: str):
                self._edges[src] = dst

            def add_conditional_edges(self, src: str, router_fn, path_map: Optional[Dict[Any, str]] = None):
                self._cond_edges[src] = router_fn
                if path_map is not None:
                    self._cond_maps[src] = dict(path_map)

            def compile(self):
                return _CompiledFallbackGraph(
                    self._entry,
                    self._nodes,
                    self._edges,
                    self._cond_edges,
                    self._cond_maps,
                )

        return _fallback_end, _FallbackStateGraph

# External/Core components from original continuous_scanner
from anomaly_detector import AnomalyDetector
from database import Database
from forensics import ForensicLogger

_ORIGINAL_SWARM_DATABASE = Database
from permutator import VectorPermutator
from probe_generator import ProbeGenerator
from rfc_chunker import RFCChunker
from rfc_fetcher import RFCFetcher
from cascade import DiscoveryCascade

# 12 Engine Modules
from engine.abnf_engine import ABNFGrammarEngine
from engine.bandit_scheduler import AdaptiveBanditScheduler
from engine.boundary_analyzer import CrossProtocolBoundaryAnalyzer
from engine.causal_classifier import CausalAnomalyClassifier
from engine.defensive_publisher import DefensiveIntelligencePublisher
from engine.delta_debugger import DeltaDebugger
from engine.differential_oracle import MultiImplementationDifferentialOracle, TargetEndpoint
from engine.errata_tracker import RFCEvolutionTracker
from engine.knowledge_graph import ResearchKnowledgeGraph
from engine.metamorphic_engine import MetamorphicTestingEngine
from engine.semantic_compiler import SemanticConstraintCompiler
from engine.sequence_engine import StatefulProtocolSequenceEngine
from engine.taxonomy import (
    AnomalyCategory,
    ImplementationAnomaly,
    NovelTechnique,
    ReproducibleVulnerability,
)
from engine.dream_world_model import ProtocolWorldModel
from engine.dream_rsi_optimizer import DreamRSIOptimizer, DreamPolicy
from engine.dream_policy_store import DreamPolicyStore
from engine.harness2_engine import Harness2ProtocolEngine, RFCHUNT_SURFACE
from engine.host_containment import HostContainmentManager

# 1. State Definition (Encompassing all original functionality + Dream-RSI + Google Research Harness²)
class ResearchState(TypedDict, total=False):
    rfc_num: str
    rfc_text: str
    fragments: List[str]
    current_fragment: str
    generated_candidates: List[Dict[str, Any]]
    current_probe: bytes
    reward: float
    current_anomaly: Optional[ImplementationAnomaly]
    current_vuln: Optional[ReproducibleVulnerability]
    novel_technique_found: Optional[str]
    cascade_results: Optional[Dict[str, Any]]
    cycle_count: int
    max_cycles: int
    baseline_resp: Optional[bytes]
    enable_dream_rsi: bool
    dream_rollouts: int
    current_dream_policy: Optional[Dict[str, Any]]
    enable_harness2: bool
    harness2_k: int
    harness2_mode: str
    harness2_runs_dir: str
    harness2_domain: str
    current_harness2_result: Optional[Dict[str, Any]]
    ooda_phase: str
    blackboard_bootstrapped: bool
    active_intent_id: Optional[str]
    active_intent: Optional[Dict[str, Any]]
    active_hints: List[Dict[str, Any]]
    task_id: str
    workspace_dir: Optional[str]
    blackboard_domain: str
    zero_anomaly_streak: int
    early_stop_triggered: bool
    dream_stack_profile: str
    history: Annotated[List[str], _merge_history]



def format_kettle_http_bytes(raw_bytes: bytes, max_len: int = 4000, is_debug: bool = True) -> str:
    """
    Formats raw HTTP wire bytes in the style of James Kettle's HTTP Terminator evaluation traces:
    - Decodes latin-1 safely.
    - Compresses long repeated byte sequences (e.g. 'A'*64040 -> 'A: AAA...{64040}').
    - Truncates oversized binary sequences unless in deep debug mode.
    """
    if not raw_bytes:
        return ""
    text = raw_bytes.decode('latin-1', errors='replace')
    
    # Compress repeated character runs longer than 24 chars (e.g. 'A'*64040 -> 'AAA...{64040}')
    def _replacer(m):
        c = m.group(1)
        length = len(m.group(0))
        return f"{c*3}...{{{length}}}"
        
    text = re.sub(r'([^\r\n])\1{23,}', _replacer, text)
    
    if len(text) > max_len and not is_debug:
        return text[:max_len] + f"\n... [truncated {len(text)-max_len} bytes; use -v/--verbose for full body]"
    return text.rstrip()


def format_clean_kettle_response(resp_bytes: bytes, latency_ms: float = 0.0, sock_error: Optional[str] = None, is_verbose: bool = False) -> Tuple[str, str]:
    """
    Parses and sanitizes server response bytes in James Kettle's publication style:
    - Never dumps minified HTML/CSS/JS or analytics tracking blobs.
    - Accurately identifies whether bytes are a true HTTP status line or an unaligned body leak.
    - Preserves vital protocol headers (Server, Content-Type, Content-Length, Connection, Transfer-Encoding).
    """
    if not resp_bytes:
        if sock_error:
            return f"[{sock_error}]", ""
        return f"[0 bytes / Connection closed by server in {latency_ms:.1f}ms]", ""

    # Check if this begins with an HTTP status line
    if resp_bytes.startswith(b"HTTP/1.") or resp_bytes.startswith(b"HTTP/2.") or resp_bytes.startswith(b"HTTP/0.9"):
        parts = resp_bytes.split(b"\r\n\r\n", 1)
        header_block = parts[0]
        body_block = parts[1] if len(parts) > 1 else b""
        
        header_lines = header_block.split(b"\r\n")
        status_line = header_lines[0].decode("latin-1", errors="replace").strip()
        
        # Filter for relevant protocol headers only (drop noisy CSP, Nel, GTM, cookies)
        key_headers = []
        for line in header_lines[1:]:
            line_str = line.decode("latin-1", errors="replace").strip()
            lower = line_str.lower()
            if any(lower.startswith(k) for k in [
                "server:", "content-type:", "content-length:", "connection:",
                "transfer-encoding:", "location:", "x-amzn-trace-id:", "trace-id:"
            ]):
                key_headers.append(line_str)
                
        # Handle body cleanly
        body_display = ""
        if body_block:
            if is_verbose:
                body_display = body_block.decode("latin-1", errors="replace").rstrip()
            else:
                body_lower = body_block[:500].lower()
                if b"<!doctype" in body_lower or b"<html" in body_lower or b"<head" in body_lower:
                    title_match = re.search(r'<title>(.*?)</title>', body_block.decode("latin-1", errors="replace"), re.IGNORECASE)
                    title_str = f' "{title_match.group(1).strip()}"' if title_match else ""
                    body_display = f"[HTML Document{title_str}: {len(body_block):,} bytes]"
                elif b"{" in body_block and b"}" in body_block and len(body_block) < 300:
                    body_display = body_block.decode("latin-1", errors="replace").strip()
                elif len(body_block) < 200 and not any(c in body_block for c in b"<>{};"):
                    body_display = body_block.decode("latin-1", errors="replace").strip()
                else:
                    body_display = f"[Body Payload: {len(body_block):,} bytes]"
                
        details = "\n".join(key_headers)
        if body_display:
            details = (details + "\n" + body_display).strip() if details else body_display
            
        summary = f"{status_line} (in {latency_ms:.1f}ms)"
        return summary, details

    # Not an HTTP status line -> It's non-HTTP data or unconsumed response body
    body_lower = resp_bytes[:300].lower()
    if b"<" in body_lower and (b"meta" in body_lower or b"div" in body_lower or b"html" in body_lower or b"style" in body_lower or b"script" in body_lower or b"!doctype" in body_lower):
        summary = f"[Unconsumed Response Body: {len(resp_bytes):,} bytes in {latency_ms:.1f}ms]"
        details = f"[Residual HTML body fragment from socket buffer: {len(resp_bytes):,} bytes]"
    else:
        summary = f"[Non-HTTP Socket Data: {len(resp_bytes):,} bytes in {latency_ms:.1f}ms]"
        details = f"[Non-HTTP data: {len(resp_bytes):,} bytes]"
        
    return summary, details


class ProtocolResearchSwarm:
    def __init__(
        self,
        host: str,
        port: int,
        db_path: str = "terminator.db",
        sec_model: Optional[str] = None,
        use_tls: bool = False,
        show_response: bool = False,
        verbose: bool = False,
        debug: bool = False,
        concurrency: int = 8,
        terminator_categories: Optional[List[str]] = None,
        preferred_model: Optional[str] = None,
        use_fusion: bool = True,
        novelty_threshold: float = 0.72,
        stack_profile: Optional[str] = None,
    ):
        host = re.sub(r"^https?://", "", str(host).strip(), flags=re.IGNORECASE).split("/")[0]
        if ":" in host and not host.startswith("["):
            host = host.split(":")[0]
        self.host = host
        self.port = port
        self.use_tls = use_tls
        self.debug = debug
        self.show_response = show_response or debug
        self.verbose = verbose or debug
        self.concurrency = max(1, concurrency)
        self.terminator_categories = terminator_categories
        self.preferred_model = preferred_model or "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"
        self.use_fusion = use_fusion
        self.probe_semaphore = threading.BoundedSemaphore(self.concurrency)
        self.llm_semaphore = threading.BoundedSemaphore(1)
        
        # Original Scanner Core Components
        self.db_path = db_path
        self.db = Database(db_path)
        self.fetcher = RFCFetcher(db=self.db)
        self.generator = ProbeGenerator(preferred_model=self.preferred_model, use_fusion=self.use_fusion, db=self.db, sec_model=sec_model)
        self.permutator = VectorPermutator(db=self.db)
        self.cascade_engine = DiscoveryCascade(preferred_model=self.preferred_model, use_fusion=self.use_fusion, db=self.db, sec_model=sec_model)
        self.forensics = ForensicLogger(target_host=host, target_port=port)
        
        # The 12 Protocol Research Modules
        self.abnf = ABNFGrammarEngine()
        self.bandit = AdaptiveBanditScheduler()
        self.compiler = SemanticConstraintCompiler()
        self.oracle = MultiImplementationDifferentialOracle(
            targets=[TargetEndpoint(name="Primary", host=host, port=port)]
        )
        self.sequence_engine = StatefulProtocolSequenceEngine()
        self.errata = RFCEvolutionTracker()
        self.metamorphic = MetamorphicTestingEngine()
        self.debugger = DeltaDebugger(host, port, use_tls=self.use_tls)
        self.classifier = CausalAnomalyClassifier(db=self.db, novelty_threshold=novelty_threshold)
        self.boundary = CrossProtocolBoundaryAnalyzer()
        self.knowledge_graph = ResearchKnowledgeGraph(db=self.db)
        self.kg_lock = threading.RLock()
        self.enable_active_audit = True
        self._reclaimed_task_ids: set = set()
        self.containment = HostContainmentManager()
        self.publisher = DefensiveIntelligencePublisher(db=self.db, containment_manager=self.containment)
        self.publisher.sync_db_findings()

        # Open Dream-RSI Engine (Modules 13-15: Replay-Tree Meta-Exploration RL)
        self.stack_profile = stack_profile
        self.dream_world_model = ProtocolWorldModel(target_host=host, target_port=port)
        self.dream_world_model.ingest_history_from_db(db_path=db_path)
        self.dream_optimizer = DreamRSIOptimizer(self.dream_world_model)
        self.dream_store = DreamPolicyStore()
        latest_pol = self.dream_store.get_latest_policy(stack_profile=stack_profile)
        self.active_meta_policy: Optional[DreamPolicy] = latest_pol
        self._zero_anomaly_streaks: Dict[Tuple[str, str], int] = {}
        if latest_pol:
            self.bandit.apply_dream_policy(latest_pol)

        # Google Research Harness² Engine (Module 16 - arXiv:2610.14224)
        self.harness2_engine = Harness2ProtocolEngine(
            target_host=host, target_port=port, db_path=db_path
        )
        self._dual_graph_engines: Dict[str, Any] = {}

        # Run-level Pass/Fail Telemetry
        self.stats_lock = threading.Lock()
        self.active_rfc_id = "RFC9112"
        self.run_stats: Dict[str, Any] = {
            "start_time": time.time(),
            "rfcs_scheduled": 0,
            "rfcs_completed": 0,
            "rfcs_errored": 0,
            "fragments_processed": 0,
            "base_probes_generated": 0,
            "total_candidates_executed": 0,
            "probes_passed": 0,
            "probes_failed_anomaly": 0,
            "socket_errors": 0,
            "triage_discarded": 0,
            "anomalies_recorded": [],
            "vulnerabilities_confirmed": [],
            "per_rfc": {},
        }

    def close(self) -> None:
        """Releases database connections and forensic file handles."""
        if hasattr(self, "db") and self.db is not None:
            self.db.close()
        if hasattr(self, "containment") and self.containment is not None:
            try:
                self.containment.close()
            except Exception:
                pass

    def __enter__(self) -> "ProtocolResearchSwarm":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _ensure_rfc_stat(self, rfc_id: str) -> Dict[str, Any]:
        if rfc_id not in self.run_stats["per_rfc"]:
            self.run_stats["per_rfc"][rfc_id] = {
                "fragments": 0,
                "base_probes": 0,
                "executed": 0,
                "passed": 0,
                "failed_anomalies": 0,
                "socket_errors": 0,
                "triage_discarded": 0,
                "confirmed_vulns": 0,
                "status": "RUNNING",
                "error": None,
            }
        return self.run_stats["per_rfc"][rfc_id]

    @staticmethod
    def _resolve_task_id(state: Optional[ResearchState]) -> str:
        val = str((state or {}).get("task_id") or "").strip()
        return val or "default"

    @staticmethod
    def _resolve_blackboard_domain(state: Optional[ResearchState]) -> str:
        raw = (state or {}).get("blackboard_domain")
        if raw is None or not str(raw).strip():
            raw = (state or {}).get("harness2_domain")
        val = str(raw or "").strip()
        if val.lower() in ("", "auto"):
            return ""
        return val

    @staticmethod
    def _parse_rfc_info(state: Optional[ResearchState]) -> Tuple[int, str]:
        raw_rfc = str((state or {}).get("rfc_num", "9112")).strip().upper().replace("RFC-", "").replace("RFC", "")
        rfc_num = 0 if raw_rfc in ("0", "MCP") or not raw_rfc.isdigit() else int(raw_rfc)
        return rfc_num, f"RFC{rfc_num}"

    def _score_meta_priority(
        self,
        base_priority: float,
        *,
        source_kind: str = "llm_candidate",
        domain: str = "",
        mutator_family: str = "",
        depth: int = 0,
        has_active_hint: bool = False,
    ) -> float:
        """Applies active Dream-RSI meta-exploration policy weights when present."""
        policy = getattr(self, "active_meta_policy", None)
        if policy is not None and hasattr(policy, "score_intent_priority"):
            try:
                return float(
                    policy.score_intent_priority(
                        float(base_priority),
                        source_kind=source_kind,
                        domain=domain,
                        mutator_family=mutator_family,
                        depth=depth,
                        has_active_hint=has_active_hint,
                    )
                )
            except Exception:
                return float(base_priority)
        return float(base_priority)

    def _get_dual_graph_engine(
        self, task_id: str, state: Optional[ResearchState] = None
    ) -> Any:
        from engine.dual_graph_engine import DualGraphAttackEngine

        eff_task = str(task_id or "default").strip() or "default"
        with self.kg_lock:
            eng = self._dual_graph_engines.get(eff_task)
            if eng is not None:
                return eng
            ws_dir = (state or {}).get("workspace_dir")
            if ws_dir:
                reports_dir = Path(str(ws_dir)) / "reports"
            elif str(self.db_path or "").strip() not in ("", ":memory:"):
                reports_dir = Path(self.db_path).resolve().parent / "reports"
            else:
                reports_dir = Path.cwd() / "reports"
            eng = DualGraphAttackEngine(
                db=self.db,
                reports_dir=reports_dir,
                task_id=eff_task,
            )
            eng.ingest_target_infrastructure(
                host=self.host,
                port=self.port,
                endpoints=["/"],
            )
            self._dual_graph_engines[eff_task] = eng
            return eng

    def _fetch_active_hints(
        self,
        task_id: str,
        domain: str,
        rfc_label: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        eff_domain = domain if domain and domain.lower() != "auto" else None
        merged: Dict[str, Dict[str, Any]] = {}
        try:
            primary_rows = self.db.get_active_hints(task_id=task_id, domain=eff_domain, limit=0)
            for row in primary_rows:
                nid = str(row.get("node_id") or "")
                if nid:
                    merged[nid] = row
            if task_id != "default":
                default_rows = self.db.get_active_hints(task_id="default", domain=eff_domain, limit=0)
                for row in default_rows:
                    nid = str(row.get("node_id") or "")
                    if nid and nid not in merged:
                        merged[nid] = row
        except Exception:
            return []

        filtered = [
            row
            for row in merged.values()
            if not rfc_label
            or str(row.get("rfc_id") or "") in ("", rfc_label)
            or (
                str(row.get("source_agent") or "") == "dream_rsi_agent"
                and bool(domain)
                and str(row.get("domain") or "").lower() == domain.lower()
            )
        ]
        filtered.sort(key=lambda r: (-float(r.get("priority", 0.0) or 0.0), int(r.get("id", 0) or 0)))
        if limit is not None and int(limit) > 0:
            return filtered[: int(limit)]
        return filtered

    def _candidate_from_intent(self, intent: Dict[str, Any]) -> Dict[str, Any]:
        payload = intent.get("payload") if isinstance(intent.get("payload"), dict) else {}
        if payload.get("raw_request"):
            cand = dict(payload)
            if not cand.get("rationale"):
                cand["rationale"] = str(intent.get("content") or "Blackboard INTENT probe")
            return cand

        content = str(intent.get("content") or "").strip()
        kg_node_id = str(payload.get("kg_node_id") or "")
        attrs = payload.get("attributes") if isinstance(payload.get("attributes"), dict) else {}
        rule_name = ""
        raw_stmt = str(attrs.get("raw_statement") or "")
        if "=" in raw_stmt:
            rule_name = raw_stmt.split("=", 1)[0].strip().rstrip("/")
        elif kg_node_id.upper().startswith("ABNF-"):
            parts = kg_node_id.split("-", 2)
            if len(parts) == 3:
                rule_name = parts[2].lower()

        raw_req = ""
        if rule_name:
            try:
                inversions = self.abnf.generate_inversions(rule_name)
                if inversions:
                    _, mut_bytes = inversions[0]
                    mut_str = mut_bytes.decode("latin-1", errors="replace")
                    upper_mut = mut_str.lstrip().upper()
                    http_methods = ("GET ", "POST ", "HEAD ", "OPTIONS ", "PUT ", "DELETE ", "CONNECT ", "TRACE ", "PRI ")
                    if any(upper_mut.startswith(m) for m in http_methods) and "HTTP/" in upper_mut:
                        raw_req = mut_str
                    elif ":" in mut_str and "\n" in mut_str:
                        hdr = mut_str.rstrip("\r\n")
                        raw_req = f"GET / HTTP/1.1\r\nHost: target.local\r\n{hdr}\r\nConnection: close\r\n\r\n"
                    else:
                        raw_req = (
                            f"POST / HTTP/1.1\r\nHost: target.local\r\n"
                            f"X-ABNF-Rule: {rule_name}\r\n"
                            f"Content-Length: {len(mut_bytes)}\r\n"
                            f"Connection: close\r\n\r\n{mut_str}"
                        )
            except Exception:
                raw_req = ""

        if not raw_req:
            try:
                synth = self.generator._synthesize_rfc_grammar_probes(content)
                if synth:
                    raw_req = str(synth[0].get("raw_request") or "")
            except Exception:
                raw_req = ""

        if not raw_req:
            raw_req = "GET / HTTP/1.1\r\nHost: target.local\r\nConnection: close\r\n\r\n"

        return {
            "raw_request": raw_req,
            "rationale": content or f"ABNF requirement {kg_node_id}",
            "is_clean": False,
            "source_type": "abnf" if kg_node_id else "intent",
            "kg_node_id": kg_node_id,
        }

    # Agent 1: Fetch and Chunk (Cairn Bootstrap)
    def fetch_and_chunk_agent(self, state: ResearchState) -> dict:
        task_id = self._resolve_task_id(state)
        domain = self._resolve_blackboard_domain(state)
        rfc_num, rfc_label = self._parse_rfc_info(state)

        with self.stats_lock:
            self.active_rfc_id = rfc_label
            r_stat = self._ensure_rfc_stat(rfc_label)

        try:
            self.db.reclaim_stale_intents(task_id=task_id)
        except Exception:
            pass

        existing_task_nodes = {
            r["node_id"]: r["status"]
            for r in self.db.get_blackboard_nodes(task_id=task_id, limit=0)
        }
        existing_all_ids = {
            r["node_id"]
            for r in self.db.get_blackboard_nodes(limit=0)
        }
        with self.kg_lock:
            self.knowledge_graph.task_id = task_id
            self.knowledge_graph.domain = domain
            self.knowledge_graph.seed_mirrored_ids(existing_all_ids)

        # Cairn Bootstrap: ActiveFlawProber baseline capabilities & findings
        audit_fact_id = f"fact:bootstrap:active_audit:{task_id}"
        if audit_fact_id not in existing_task_nodes and getattr(self, "enable_active_audit", True):
            try:
                from engine.active_flaw_prober import ActiveFlawProber
                orig_mod = getattr(ActiveFlawProber.run_active_audit, "__module__", "")
                is_patched = orig_mod != "engine.active_flaw_prober"
                if os.environ.get("RFCHUNT_OFFLINE") != "1" or is_patched:
                    prober = ActiveFlawProber(
                        host=self.host,
                        port=self.port,
                        use_tls=self.use_tls,
                        timeout=2.0,
                        db=self.db,
                        on_trace=lambda *_a, **_kw: None,
                    )
                    prober_vulns = prober.run_active_audit() or []
                    for idx, pv in enumerate(prober_vulns):
                        if isinstance(pv, dict):
                            vid = str(pv.get("vuln_id") or f"ACTIVE-{idx+1}")
                            aid = str(pv.get("anomaly_id") or "")
                            imp = str(pv.get("impact") or "UNKNOWN")
                            prov = str(pv.get("provenance_chain") or pv.get("behavior") or "ActiveFlawProber")
                        else:
                            vid = str(getattr(pv, "vuln_id", f"ACTIVE-{idx+1}"))
                            aid = str(getattr(pv, "anomaly_id", ""))
                            imp_obj = getattr(pv, "impact", "UNKNOWN")
                            imp = str(getattr(imp_obj, "value", imp_obj))
                            prov = str(getattr(pv, "provenance_chain", "ActiveFlawProber"))
                        self.db.add_fact(
                            f"ActiveFlawProber finding {vid} ({imp}): {prov}",
                            node_id=f"fact:active_flaw:{task_id}:{vid}",
                            task_id=task_id,
                            domain=domain,
                            rfc_id=rfc_label,
                            source_agent="ActiveFlawProber",
                            payload={"vuln_id": vid, "anomaly_id": aid, "impact": imp, "provenance": prov},
                        )
                    self.db.add_fact(
                        f"ActiveFlawProber baseline audit completed against {self.host}:{self.port} ({len(prober_vulns)} findings)",
                        node_id=audit_fact_id,
                        task_id=task_id,
                        domain=domain,
                        rfc_id=rfc_label,
                        source_agent="ActiveFlawProber",
                        payload={"host": self.host, "port": self.port, "findings_count": len(prober_vulns)},
                    )
            except Exception as exc:
                self.db.add_fact(
                    f"ActiveFlawProber baseline audit handled safely against {self.host}:{self.port}: {exc}",
                    node_id=audit_fact_id,
                    task_id=task_id,
                    domain=domain,
                    rfc_id=rfc_label,
                    source_agent="ActiveFlawProber",
                    payload={"host": self.host, "port": self.port, "error": str(exc)},
                )

        # Fetch actual RFC text
        rfc_text = self.fetcher.fetch_rfc_by_number(rfc_num) or state.get("rfc_text") or ""
        if not rfc_text:
            with self.stats_lock:
                r_stat["status"] = "UNAVAILABLE"
            unavail_fact_id = f"fact:bootstrap:rfc_unavailable:{task_id}:{rfc_label}"
            if unavail_fact_id not in existing_task_nodes:
                self.db.add_fact(
                    f"{rfc_label} unavailable or empty during bootstrap.",
                    node_id=unavail_fact_id,
                    task_id=task_id,
                    domain=domain,
                    rfc_id=rfc_label,
                    source_agent="fetch_and_chunk_agent",
                )
            return {
                "rfc_text": "",
                "fragments": list(state.get("fragments") or []),
                "blackboard_bootstrapped": True,
                "task_id": task_id,
                "blackboard_domain": domain,
                "history": [f"fetch_and_chunk: {rfc_label} unavailable or empty."],
            }

        # Mod 1 & 3: Extractor / Compiler + KnowledgeGraph blackboard seeding
        abnf_reqs = self.abnf.extract_from_rfc_text(rfc_label, rfc_text)
        with self.kg_lock:
            self.knowledge_graph.add_node(
                rfc_label,
                "RFC",
                f"Specification {rfc_label}",
                attributes={"rfc_id": rfc_label, "domain": domain, "task_id": task_id},
            )
            for req in abnf_reqs:
                self.knowledge_graph.add_node(
                    req.requirement_id,
                    "REQUIREMENT",
                    req.raw_statement[:80],
                    attributes={
                        "rfc_id": rfc_label,
                        "domain": domain,
                        "task_id": task_id,
                        "raw_statement": req.raw_statement,
                        "formal_expression": req.formal_expression,
                    },
                )
                self.knowledge_graph.add_edge(rfc_label, req.requirement_id, "DEFINES")
                kg_bb_id = f"kg:{req.requirement_id}"
                if kg_bb_id not in existing_task_nodes and kg_bb_id in existing_all_ids:
                    abnf_seed_id = f"intent:abnf:{task_id}:{req.requirement_id}"
                    if abnf_seed_id not in existing_task_nodes:
                        self.db.queue_intent(
                            f"[REQUIREMENT] {req.raw_statement[:80]}",
                            priority=1.0,
                            node_id=abnf_seed_id,
                            task_id=task_id,
                            domain=domain,
                            rfc_id=rfc_label,
                            source_agent="fetch_and_chunk_agent",
                            payload={
                                "kg_node_id": req.requirement_id,
                                "kg_node_type": "REQUIREMENT",
                                "label": req.raw_statement[:80],
                                "attributes": {
                                    "rfc_id": rfc_label,
                                    "domain": domain,
                                    "raw_statement": req.raw_statement,
                                },
                            },
                        )
                        existing_task_nodes[abnf_seed_id] = "PENDING"

        # Chunk for LLM Generator (prioritizing Terminator framing/delimiter fragments)
        fragments = RFCChunker.chunk_document_for_terminator(rfc_text, rfc_num=rfc_num)
        if not fragments and state.get("fragments"):
            fragments = list(state.get("fragments") or [])
        rfc_fact_id = f"fact:bootstrap:rfc:{task_id}:{rfc_label}"
        if rfc_fact_id not in existing_task_nodes:
            self.db.save_fragments(rfc_label, fragments)
            self.db.add_fact(
                f"Bootstrapped {rfc_label}: extracted {len(abnf_reqs)} ABNF rules and {len(fragments)} fragments.",
                node_id=rfc_fact_id,
                task_id=task_id,
                domain=domain,
                rfc_id=rfc_label,
                source_agent="fetch_and_chunk_agent",
                payload={
                    "rfc_id": rfc_label,
                    "abnf_count": len(abnf_reqs),
                    "fragment_count": len(fragments),
                },
            )

        return {
            "rfc_text": rfc_text,
            "fragments": fragments,
            "blackboard_bootstrapped": True,
            "task_id": task_id,
            "blackboard_domain": domain,
            "history": [f"fetch_and_chunk: Fetched {rfc_label}, Extracted {len(abnf_reqs)} ABNF rules, Chunked into {len(fragments)} fragments."],
        }

    # Agent 2: LLM Probe Generation (Cairn Reason)
    def llm_generator_agent(self, state: ResearchState) -> dict:
        task_id = self._resolve_task_id(state)
        domain = self._resolve_blackboard_domain(state)
        _, rfc_label = self._parse_rfc_info(state)

        fragments = list(state.get("fragments", []))
        new_cycle_count = int(state.get("cycle_count", 0) or 0) + 1
        dg_created: List[str] = []
        try:
            dg_engine = self._get_dual_graph_engine(task_id, state=state)
            dg_created = dg_engine.reason_from_blackboard_facts(
                db=self.db,
                task_id=task_id,
                round_num=new_cycle_count,
            ) or []
        except Exception as exc:
            if self.debug:
                print(f"[llm_generator_agent] [!] DualGraph reason hook skipped: {exc}")

        if not fragments:
            empty_hist = ["llm_generator: No fragments left to process."]
            if dg_created:
                empty_hist.append(
                    f"llm_generator: DualGraph queued {len(dg_created)} multi-hop intent(s)."
                )
            return {
                "generated_candidates": [],
                "cycle_count": new_cycle_count,
                "history": empty_hist,
            }

        current_frag_tuple = fragments.pop(0)
        frag_text = current_frag_tuple[0] if isinstance(current_frag_tuple, tuple) else current_frag_tuple
        frag_score = (
            float(current_frag_tuple[2])
            if isinstance(current_frag_tuple, tuple) and len(current_frag_tuple) >= 3
            else 1.0
        )

        # Fetch live HINT and FACT nodes from SQLite blackboard
        active_hint_rows = self._fetch_active_hints(task_id=task_id, domain=domain, rfc_label=rfc_label, limit=50)
        hint_texts = [str(h.get("content") or "").strip() for h in active_hint_rows if str(h.get("content") or "").strip()]
        fact_rows = self.db.get_facts(task_id=task_id, limit=25)
        fact_texts = [str(f.get("content") or "").strip() for f in fact_rows if str(f.get("content") or "").strip()]

        preview = frag_text.strip().replace("\r", " ").replace("\n", " ")[:70]
        print(f"\n[llm_generator_agent] [Cycle {new_cycle_count}/{state.get('max_cycles', 3)}] Synthesizing probes for fragment ({len(fragments) + 1} remaining in queue): \"{preview}...\"")

        # Call Local LLM to generate probes based on raw RFC fragment + blackboard hints/facts
        with self.llm_semaphore:
            gen_fn = self.generator.generate_candidate_probes
            try:
                sig = inspect.signature(gen_fn)
                gen_kwargs: Dict[str, Any] = {}
                if "hints" in sig.parameters:
                    gen_kwargs["hints"] = hint_texts or None
                if "facts" in sig.parameters:
                    gen_kwargs["facts"] = fact_texts or None
                llm_probes = gen_fn(frag_text, **gen_kwargs)
            except (TypeError, ValueError):
                llm_probes = gen_fn(frag_text)

        # Retain base LLM probes and append permuted variants
        all_candidates = list(llm_probes)
        for p in llm_probes:
            perms = self.permutator.permute_probe(p, categories=self.terminator_categories)
            all_candidates.extend(perms)

        # Persist candidate probes as PENDING INTENTs on the SQLite blackboard (never reset DONE/CLAIMED/PENDING)
        existing_intents = {
            r["node_id"]: r["status"]
            for r in self.db.list_intents(task_id=task_id, limit=0)
        }
        queued_count = 0
        for cand in all_candidates:
            raw_req_val = cand.get("raw_request", "")
            if isinstance(raw_req_val, bytes):
                raw_req_str = raw_req_val.decode("latin-1", errors="replace")
            else:
                raw_req_str = str(raw_req_val or "")
            if not raw_req_str.strip():
                continue

            req_hash = hashlib.sha1(raw_req_str.encode("latin-1", errors="replace")).hexdigest()[:16]
            cand_node_id = f"intent:llm:{task_id}:{rfc_label}:{req_hash}"
            if existing_intents.get(cand_node_id) in ("DONE", "CLAIMED", "PENDING"):
                continue

            src_type = str(cand.get("source_type") or "llm")
            base_boost = 10.0 if src_type in ("llm", "fusion", "grammar") else 5.0
            base_prio = float(frag_score) + base_boost
            prio = self._score_meta_priority(
                base_prio,
                source_kind="abnf_seed" if src_type == "abnf" else "llm_candidate",
                domain=domain,
                mutator_family=str(cand.get("mutator_family") or cand.get("mutation_name") or ""),
                depth=max(0, new_cycle_count - 1),
                has_active_hint=bool(hint_texts),
            )
            cand_payload = {
                "raw_request": raw_req_str,
                "rationale": str(cand.get("rationale") or ""),
                "is_clean": bool(cand.get("is_clean", False)),
                "source_type": src_type,
                "probe_id": cand.get("probe_id"),
                "fragment_id": cand.get("fragment_id"),
                "rfc_id": rfc_label,
                "hints_applied": len(hint_texts),
            }
            self.db.queue_intent(
                raw_req_str,
                priority=prio,
                node_id=cand_node_id,
                task_id=task_id,
                domain=domain,
                rfc_id=rfc_label,
                source_agent="llm_generator_agent",
                payload=cand_payload,
            )
            existing_intents[cand_node_id] = "PENDING"
            queued_count += 1

        with self.stats_lock:
            self.run_stats["fragments_processed"] += 1
            self.run_stats["base_probes_generated"] += len(llm_probes)
            r_stat = self._ensure_rfc_stat(self.active_rfc_id)
            r_stat["fragments"] += 1
            r_stat["base_probes"] += len(llm_probes)

        dg_note = f", dg_intents={len(dg_created)}" if dg_created else ""
        print(f"[llm_generator_agent] -> LLM generated {len(llm_probes)} base probes -> {len(all_candidates)} total candidates ({queued_count} intents queued, {len(hint_texts)} hints{dg_note}).")
        return {
            "fragments": fragments,
            "current_fragment": frag_text,
            "generated_candidates": all_candidates,
            "active_hints": active_hint_rows,
            "cycle_count": new_cycle_count,
            "task_id": task_id,
            "blackboard_domain": domain,
            "history": [f"llm_generator: Fragment processed (cycle {new_cycle_count}). LLM yielded {len(llm_probes)} base probes -> {len(all_candidates)} total candidates ({queued_count} intents queued{dg_note})."],
        }

    # Route: Check if we have candidates to test (Legacy helper retained for backward compatibility)
    def route_after_generation(self, state: ResearchState) -> str:
        cands = state.get("generated_candidates", [])
        if not cands:
            if not state.get("fragments") or state.get("cycle_count", 0) >= state.get("max_cycles", 3):
                if state.get("enable_dream_rsi", False):
                    return "dream_rsi_agent"
                return END
            return "llm_generator_agent"
        return "execution_oracle_agent"

    def _evaluate_single_candidate(self, candidate: Dict[str, Any]) -> Dict[str, Any]:
        """Worker evaluating an individual candidate probe guarded by self.probe_semaphore."""
        with self.probe_semaphore:
            raw_req = candidate.get("raw_request", b"")
            if isinstance(raw_req, bytes):
                probe_str = raw_req.decode("latin-1", errors="replace")
            else:
                probe_str = str(raw_req)

            if "\r\n" not in probe_str and "\\r\\n" in probe_str:
                try:
                    probe_str = probe_str.encode("utf-8").decode("unicode_escape")
                except Exception:
                    probe_str = probe_str.replace("\\r\\n", "\r\n")

            probe_str = probe_str.replace("target.local", self.host)
            nested_marker = f"GET /terminator_marker_8821 HTTP/1.1\r\nHost: {self.host}\r\nX-Ignore: 1\r\n\r\n"
            probe_str = probe_str.replace("$PAYLOAD", nested_marker)
            if "\r\n\r\n" in probe_str and re.search(r"Content-Length:\s*(\$LENGTH|N)\b", probe_str, re.IGNORECASE):
                _, body_part = probe_str.split("\r\n\r\n", 1)
                body_len = len(body_part.encode("latin-1", errors="replace"))
                probe_str = re.sub(
                    r"(Content-Length:\s*)(?:\$LENGTH|N)\b",
                    rf"\g<1>{body_len}",
                    probe_str,
                    flags=re.IGNORECASE,
                )
            probe_bytes = probe_str.encode("latin-1", errors="replace")
                
            # Run stateful pipeline engine (Mod 5)
            seq_report = self.sequence_engine.run_pipelined_canary_sequence(
                self.host, self.port, probe_bytes, use_tls=self.use_tls
            )
            
            # Telemetry: Extract target host response
            candidate_step = next((s for s in seq_report.steps if "Candidate" in s.step_name), None)
            if candidate_step:
                resp_bytes = candidate_step.received_bytes
                status_code = candidate_step.status_code
                latency_ms = candidate_step.latency * 1000
                sock_err = candidate_step.socket_error
            elif seq_report.steps:
                last_step = seq_report.steps[-1]
                resp_bytes = last_step.received_bytes
                status_code = last_step.status_code
                latency_ms = last_step.latency * 1000
                sock_err = last_step.socket_error
            else:
                resp_bytes = b""
                status_code = 0
                latency_ms = 0.0
                sock_err = seq_report.details or "No response"

            # Format human-readable response summary and sanitized details
            resp_summary, resp_details = format_clean_kettle_response(
                resp_bytes, latency_ms=latency_ms, sock_error=sock_err, is_verbose=self.verbose
            )

            baseline_step = next((s for s in seq_report.steps if "Baseline" in s.step_name), None)
            baseline_resp_bytes = baseline_step.received_bytes if baseline_step else b""

            anomaly = None
            if seq_report.has_desynchronization or seq_report.has_pipeline_leak:
                anomaly = ImplementationAnomaly(
                    anomaly_id=f"ANOM-SEQ-{int(time.time() * 1000)}",
                    target_engine=f"{self.host}:{self.port}",
                    category=AnomalyCategory.PIPELINE_LEAK if seq_report.has_pipeline_leak else AnomalyCategory.PARSER_DIVERGENCE,
                    observed_behavior=seq_report.details,
                    expected_behavior="Clean request separation.",
                    raw_probe=probe_bytes,
                    raw_response=resp_bytes if resp_bytes else (seq_report.steps[-1].received_bytes if seq_report.steps else b""),
                )

            # Check single-response Anomaly Detection Cascade (Text/Binary Blend, Double HTML, Inline Headers, Clean Dual-Response, Status-Line Reflection, Range Cache Mismatch)
            if not anomaly and resp_bytes:
                cascade_anoms = AnomalyDetector.analyze_response(
                    resp_bytes,
                    baseline_response=baseline_resp_bytes,
                    is_clean_probe=bool(candidate.get("is_clean", False)),
                    db=self.db,
                )
                if cascade_anoms:
                    first_anom = cascade_anoms[0]
                    anomaly = ImplementationAnomaly(
                        anomaly_id=f"ANOM-CASC-{int(time.time() * 1000)}",
                        target_engine=f"{self.host}:{self.port}",
                        category=AnomalyCategory.STATE_DESYNC if first_anom["type"] == "clean_dual_response" else AnomalyCategory.PARSER_DIVERGENCE,
                        observed_behavior=f"[{first_anom['type']}] {first_anom['description']}",
                        expected_behavior="Single well-framed HTTP response without structural anomalies.",
                        raw_probe=probe_bytes,
                        raw_response=resp_bytes,
                    )

            # Fallback to Metamorphic Oracle (Mod 7/4) on base probes if no sequence anomaly
            if not anomaly and candidate.get("source_type") in ("llm", "fusion", None):
                meta_results = self.metamorphic.test_metamorphic_invariance(
                    self.host, self.port, probe_bytes, use_tls=self.use_tls
                )
                for mr, is_valid, reason, meta_anomaly in meta_results:
                    if self.debug:
                        print(f"[*] METAMORPHIC ORACLE [{mr.relation_id}] -> {reason}")
                    if not is_valid and meta_anomaly:
                        anomaly = meta_anomaly
                        break

            # Record live step in Dream-RSI World Model
            self.dream_world_model.record_step(
                probe_bytes=probe_bytes,
                status_code=status_code,
                raw_response=resp_bytes,
                latency=latency_ms / 1000.0,
                is_anomaly=bool(anomaly),
                anomaly_category=anomaly.category.value if anomaly else None,
                is_vulnerability=False,
                details=resp_summary,
            )

            return {
                "candidate": candidate,
                "probe_bytes": probe_bytes,
                "seq_report": seq_report,
                "resp_bytes": resp_bytes,
                "resp_summary": resp_summary,
                "resp_details": resp_details,
                "anomaly": anomaly,
                "baseline_resp_bytes": baseline_resp_bytes,
            }

    def _record_and_print_eval_item(self, item: Dict[str, Any]) -> None:
        proto_prefix = "https" if self.use_tls else "http"
        p_bytes = item["probe_bytes"]
        seq_report = item["seq_report"]
        resp_summary = item["resp_summary"]
        resp_details = item["resp_details"]
        anomaly = item["anomaly"]

        with self.stats_lock:
            self.run_stats["total_candidates_executed"] += 1
            r_stat = self._ensure_rfc_stat(self.active_rfc_id)
            r_stat["executed"] += 1
            if anomaly:
                self.run_stats["probes_failed_anomaly"] += 1
                r_stat["failed_anomalies"] += 1
                self.run_stats["anomalies_recorded"].append({
                    "rfc": self.active_rfc_id,
                    "anomaly_id": anomaly.anomaly_id,
                    "category": anomaly.category.value,
                    "behavior": anomaly.observed_behavior,
                })
            elif not item["resp_bytes"] and any(s.socket_error for s in seq_report.steps):
                self.run_stats["socket_errors"] += 1
                r_stat["socket_errors"] += 1
            else:
                self.run_stats["probes_passed"] += 1
                r_stat["passed"] += 1

        if self.debug:
            print(f"\n{'='*75}")
            print("[*] PROTOCOL EVALUATION TRACE [Kettle Evaluation Oracle] (Threaded Semaphore Pool)")
            print(f"{'='*75}")
            print(f"[CONNECT] -> {proto_prefix}://{self.host}:{self.port} (Socket Connected | TLS: {self.use_tls})")
            for idx, s in enumerate(seq_report.steps, 1):
                sent_fmt = format_kettle_http_bytes(s.sent_bytes, max_len=2000, is_debug=self.verbose)
                s_sum, s_det = format_clean_kettle_response(
                    s.received_bytes, latency_ms=s.latency * 1000, sock_error=s.socket_error, is_verbose=self.verbose
                )
                print(f"\n>>> [REQ {idx}: {s.step_name.upper()}] ({len(s.sent_bytes)} bytes)")
                print(sent_fmt)
                print(f"\n<<< [RESP {idx}] {s_sum}")
                if s_det:
                    print(s_det)
            print("\n--- SEQUENCE EVALUATION ---")
            print(f"  Desynchronization : {seq_report.has_desynchronization}")
            print(f"  Pipeline Leak     : {seq_report.has_pipeline_leak}")
            print(f"  Verdict           : {seq_report.details}")
            print(f"{'='*75}\n")
        elif self.show_response or self.verbose:
            print(f"\n{'='*28} PROBE TRANSMISSION {'='*28}")
            print(f"Target: {proto_prefix}://{self.host}:{self.port}")
            print(f"--- Raw Probe Sent ({len(p_bytes)} bytes) ---")
            print(format_kettle_http_bytes(p_bytes, max_len=2000, is_debug=self.verbose))
            print(f"--- Host Response: {resp_summary} ---")
            if resp_details:
                print(resp_details)
            print(f"{'='*76}\n")

    # Agent 3: Execution and Differential Oracle (Cairn Explore)
    def execution_oracle_agent(self, state: ResearchState) -> dict:
        task_id = self._resolve_task_id(state)
        domain = self._resolve_blackboard_domain(state)
        _, rfc_label = self._parse_rfc_info(state)

        worker_id = f"oracle:{os.getpid()}:{threading.get_ident()}"
        intent = self.db.claim_next_intent(
            worker_id,
            task_id=task_id,
            domain=domain or None,
            include_global=bool(domain),
        )

        if intent is not None:
            intent_domain = domain or str(intent.get("domain") or "")
            intent_rfc = str(intent.get("rfc_id") or rfc_label)
            intent_completed = False

            try:
                candidate = self._candidate_from_intent(intent)
                kg_node_id = str(candidate.get("kg_node_id") or "")
                item = self._evaluate_single_candidate(candidate)

                self._record_and_print_eval_item(item)
                detected_anomaly = item["anomaly"]

                if detected_anomaly:
                    self.db.save_implementation_anomaly(
                        anomaly_id=detected_anomaly.anomaly_id,
                        target_engine=detected_anomaly.target_engine,
                        category=detected_anomaly.category.value,
                        observed_behavior=detected_anomaly.observed_behavior,
                        expected_behavior=detected_anomaly.expected_behavior,
                        raw_probe=detected_anomaly.raw_probe.decode("latin-1", errors="replace"),
                        raw_response=detected_anomaly.raw_response.decode("latin-1", errors="replace"),
                    )
                    self.db.complete_intent(
                        intent["node_id"],
                        status="DONE",
                        result_payload={
                            "outcome": "ANOMALY",
                            "anomaly_id": detected_anomaly.anomaly_id,
                            "category": detected_anomaly.category.value,
                        },
                    )
                    intent_completed = True
                    self.db.add_fact(
                        f"Anomaly {detected_anomaly.anomaly_id} ({detected_anomaly.category.value}): {detected_anomaly.observed_behavior}",
                        node_id=f"fact:anomaly:{detected_anomaly.anomaly_id}",
                        task_id=task_id,
                        domain=intent_domain,
                        rfc_id=intent_rfc,
                        source_agent="execution_oracle_agent",
                        parent_node_id=intent["node_id"],
                        payload={
                            "anomaly_id": detected_anomaly.anomaly_id,
                            "category": detected_anomaly.category.value,
                            "resp_summary": item["resp_summary"],
                        },
                    )
                    if kg_node_id:
                        with self.kg_lock:
                            self.knowledge_graph.task_id = task_id
                            self.knowledge_graph.domain = intent_domain
                            self.knowledge_graph.record_testing_event(
                                kg_node_id, detected_anomaly.anomaly_id, is_vulnerability=False
                            )
                    self._zero_anomaly_streaks[(task_id, intent_rfc)] = 0
                    return {
                        "active_intent_id": intent["node_id"],
                        "active_intent": intent,
                        "generated_candidates": [],
                        "current_probe": item["probe_bytes"],
                        "current_anomaly": detected_anomaly,
                        "baseline_resp": item["baseline_resp_bytes"],
                        "zero_anomaly_streak": 0,
                        "history": [f"execution_oracle: Claimed {intent['node_id']} -> ANOMALY DETECTED ({detected_anomaly.anomaly_id})."],
                    }

                self.db.complete_intent(
                    intent["node_id"],
                    status="DONE",
                    result_payload={
                        "outcome": "CONFORMANT",
                        "resp_summary": item["resp_summary"],
                    },
                )
                intent_completed = True
                self.db.add_fact(
                    f"Target conformant for {str(intent.get('content') or '')[:120]} -> {item['resp_summary']}",
                    node_id=f"fact:conformant:{intent['node_id']}",
                    task_id=task_id,
                    domain=intent_domain,
                    rfc_id=intent_rfc,
                    source_agent="execution_oracle_agent",
                    parent_node_id=intent["node_id"],
                    payload={"resp_summary": item["resp_summary"]},
                )
                if kg_node_id:
                    with self.kg_lock:
                        self.knowledge_graph.task_id = task_id
                        self.knowledge_graph.domain = intent_domain
                        self.knowledge_graph.record_testing_event(
                            kg_node_id, f"CONFORM-{intent['node_id']}", is_vulnerability=False
                        )
                prev_streak = int(
                    state.get(
                        "zero_anomaly_streak",
                        self._zero_anomaly_streaks.get((task_id, intent_rfc), 0),
                    )
                    or 0
                )
                new_streak = prev_streak + 1
                self._zero_anomaly_streaks[(task_id, intent_rfc)] = new_streak
                return {
                    "active_intent_id": None,
                    "active_intent": None,
                    "generated_candidates": [],
                    "current_probe": item["probe_bytes"],
                    "current_anomaly": None,
                    "baseline_resp": item["baseline_resp_bytes"],
                    "zero_anomaly_streak": new_streak,
                    "history": [f"execution_oracle: Claimed {intent['node_id']} -> Host: {item['resp_summary']} | Conformant."],
                }
            except Exception as exc:
                if not intent_completed:
                    self.db.complete_intent(
                        intent["node_id"],
                        status="FAILED",
                        result_payload={"error": str(exc)},
                    )
                self.db.add_fact(
                    f"Evaluation failed for intent {intent['node_id']}: {exc}",
                    node_id=f"fact:failed:{intent['node_id']}",
                    task_id=task_id,
                    domain=intent_domain,
                    rfc_id=intent_rfc,
                    source_agent="execution_oracle_agent",
                    parent_node_id=intent["node_id"],
                    payload={"error": str(exc)},
                )
                return {
                    "active_intent_id": None,
                    "active_intent": None,
                    "generated_candidates": [],
                    "current_anomaly": None,
                    "history": [f"execution_oracle: Intent {intent['node_id']} FAILED ({exc})."],
                }

        # Legacy fallback when called directly with volatile generated_candidates and no DB intents
        cands = list(state.get("generated_candidates") or [])
        if not cands:
            return {
                "active_intent_id": None,
                "active_intent": None,
                "current_anomaly": None,
                "history": ["execution_oracle: No pending intents or candidates to execute."],
            }

        batch_size = min(len(cands), self.concurrency)
        batch = [cands.pop(0) for _ in range(batch_size)]

        if self.concurrency > 1 and len(batch) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as executor:
                eval_results = list(executor.map(self._evaluate_single_candidate, batch))
        else:
            eval_results = [self._evaluate_single_candidate(b) for b in batch]

        detected_anomaly = None
        detected_probe = b""
        detected_baseline = b""
        first_resp_summary = ""

        for item in eval_results:
            if not first_resp_summary:
                first_resp_summary = item["resp_summary"]
            self._record_and_print_eval_item(item)
            if item["anomaly"] and not detected_anomaly:
                detected_anomaly = item["anomaly"]
                detected_probe = item["probe_bytes"]
                detected_baseline = item["baseline_resp_bytes"]

        if detected_anomaly:
            self.db.save_implementation_anomaly(
                anomaly_id=detected_anomaly.anomaly_id,
                target_engine=detected_anomaly.target_engine,
                category=detected_anomaly.category.value,
                observed_behavior=detected_anomaly.observed_behavior,
                expected_behavior=detected_anomaly.expected_behavior,
                raw_probe=detected_anomaly.raw_probe.decode("latin-1", errors="replace"),
                raw_response=detected_anomaly.raw_response.decode("latin-1", errors="replace"),
            )
            return {
                "generated_candidates": cands,
                "current_probe": detected_probe,
                "current_anomaly": detected_anomaly,
                "baseline_resp": detected_baseline,
                "history": [f"execution_oracle (multithreaded): Batch of {len(batch)} probes completed. ANOMALY DETECTED! Saved to DB ({detected_anomaly.anomaly_id})."],
            }

        last_item = eval_results[-1] if eval_results else {}
        return {
            "generated_candidates": cands,
            "current_probe": last_item.get("probe_bytes", b""),
            "current_anomaly": None,
            "baseline_resp": last_item.get("baseline_resp_bytes", b""),
            "history": [f"execution_oracle (multithreaded): Batch of {len(batch)} probes evaluated concurrently -> Host: {first_resp_summary} | Target healthy/conformant."],
        }

    # Legacy routing helper retained for backward compatibility
    def route_after_execution(self, state: ResearchState) -> str:
        if state.get("current_anomaly"):
            return "triage_debugger_agent"
        if state.get("generated_candidates"):
            return "execution_oracle_agent"
        if state.get("cycle_count", 0) >= state.get("max_cycles", 3) or not state.get("fragments"):
            if state.get("enable_dream_rsi", False):
                return "dream_rsi_agent"
            return END
        return "llm_generator_agent"

    # Agent 4: Triage & Delta Debugger (Cairn Explore)
    def triage_debugger_agent(self, state: ResearchState) -> dict:
        task_id = self._resolve_task_id(state)
        domain = self._resolve_blackboard_domain(state)
        _, rfc_label = self._parse_rfc_info(state)

        anomaly = state.get("current_anomaly")
        if anomaly is None:
            return {
                "current_anomaly": None,
                "current_vuln": None,
                "active_intent_id": None,
                "active_intent": None,
                "history": ["triage_debugger: No anomaly in state."],
            }
        baseline_resp = state.get("baseline_resp")

        # 1. Framing Artifact / Leftover Baseline Guard
        is_artifact, artifact_reason = self.classifier.is_framing_artifact(anomaly, baseline_resp=baseline_resp)
        if is_artifact:
            with self.stats_lock:
                self.run_stats["triage_discarded"] += 1
                self._ensure_rfc_stat(self.active_rfc_id)["triage_discarded"] += 1
            return {
                "current_anomaly": None,
                "current_vuln": None,
                "active_intent_id": None,
                "active_intent": None,
                "history": [f"triage_debugger: Discarded anomaly: {artifact_reason}"],
            }

        # 2. Environmental Noise Filter
        is_noise = self.classifier.filter_environmental_noise(anomaly, baseline_is_healthy=True, baseline_resp=baseline_resp)
        if is_noise:
            with self.stats_lock:
                self.run_stats["triage_discarded"] += 1
                self._ensure_rfc_stat(self.active_rfc_id)["triage_discarded"] += 1
            return {
                "current_anomaly": None,
                "current_vuln": None,
                "active_intent_id": None,
                "active_intent": None,
                "history": ["triage_debugger: Discarded anomaly as environmental noise / framing artifact."],
            }

        # 3. Minimize & Reproduce (Mod 8) — strict 100% (n/n, n >= 3) gate
        from engine.epistemic_state import is_strictly_reproducible

        vuln = self.debugger.minimize_and_reproduce(anomaly, max_verification_trials=3)
        if is_strictly_reproducible(
            vuln.verification_attempts,
            vuln.successful_reproductions,
            vuln.reproducibility_rate,
            min_trials=3,
        ):
            # 4. Evidence Validation Gate
            is_valid_evidence, evidence_reason = self.classifier.validate_evidence(vuln, anomaly, baseline_resp=baseline_resp)
            if not is_valid_evidence:
                with self.stats_lock:
                    self.run_stats["triage_discarded"] += 1
                    self._ensure_rfc_stat(self.active_rfc_id)["triage_discarded"] += 1
                return {
                    "current_anomaly": None,
                    "current_vuln": None,
                    "active_intent_id": None,
                    "active_intent": None,
                    "history": [f"triage_debugger: Discarded finding: evidence validator rejected ({evidence_reason})."],
                }

            # SAVE to Database
            self.db.save_reproducible_vulnerability(
                vuln_id=vuln.vuln_id,
                anomaly_id=anomaly.anomaly_id,
                impact=vuln.impact.value,
                minimized_probe=vuln.minimized_probe.decode("latin-1", errors="replace"),
                reproducibility_rate=vuln.reproducibility_rate,
                verification_attempts=vuln.verification_attempts,
                successful_reproductions=vuln.successful_reproductions,
                delta_debug_steps=vuln.delta_debug_steps,
                provenance_chain=vuln.provenance_chain,
            )

            # Commit confirmed vulnerability FACT onto blackboard
            self.db.add_fact(
                f"Confirmed {vuln.impact.value} vulnerability {vuln.vuln_id}: {anomaly.observed_behavior}",
                node_id=f"fact:vuln:{vuln.vuln_id}:{task_id}",
                task_id=task_id,
                domain=domain,
                rfc_id=rfc_label,
                source_agent="triage_debugger_agent",
                parent_node_id=str(state.get("active_intent_id") or ""),
                payload={
                    "vuln_id": vuln.vuln_id,
                    "anomaly_id": anomaly.anomaly_id,
                    "impact": vuln.impact.value,
                    "reproducibility_rate": vuln.reproducibility_rate,
                    "minimized_probe": vuln.minimized_probe.decode("latin-1", errors="replace"),
                    "observed_behavior": anomaly.observed_behavior,
                },
            )

            # Novelty Classifier (Mod 9 + AIxCC #4 Structural Fingerprint & Offline Corpus)
            classify_fn = self.classifier.classify_novelty
            try:
                _cls_sig = inspect.signature(classify_fn)
                if "oracle_violated" in _cls_sig.parameters:
                    is_novel, tech = classify_fn(
                        vuln,
                        anomaly=anomaly,
                        oracle_violated=True,
                        baseline_resp=baseline_resp,
                    )
                else:
                    is_novel, tech = classify_fn(vuln)
            except (TypeError, ValueError):
                is_novel, tech = classify_fn(vuln)
            novel_name = None
            if is_novel and tech:
                self.db.save_novel_technique(
                    technique_id=tech.technique_id, title=tech.title,
                    conceptual_model=tech.conceptual_model, inversion_pattern=tech.inversion_pattern,
                    affected_architectures=tech.affected_architectures, supporting_vulnerabilities=tech.supporting_vulnerabilities,
                    recommended_mitigation=tech.recommended_mitigation
                )
                novel_name = tech.title

            with self.stats_lock:
                r_stat = self._ensure_rfc_stat(self.active_rfc_id)
                r_stat["confirmed_vulns"] += 1
                self.run_stats["vulnerabilities_confirmed"].append({
                    "rfc": self.active_rfc_id,
                    "vuln_id": vuln.vuln_id,
                    "anomaly_id": anomaly.anomaly_id,
                    "impact": vuln.impact.value,
                    "repro": f"{vuln.reproducibility_rate * 100:.0f}% ({vuln.successful_reproductions}/{vuln.verification_attempts})",
                    "behavior": anomaly.observed_behavior,
                })

            return {
                "current_vuln": vuln,
                "novel_technique_found": novel_name,
                "history": [f"triage_debugger: Confirmed Vulnerability {vuln.vuln_id}! Saved to DB."],
            }

        with self.stats_lock:
            self.run_stats["triage_discarded"] += 1
            self._ensure_rfc_stat(self.active_rfc_id)["triage_discarded"] += 1
        return {
            "current_anomaly": None,
            "current_vuln": None,
            "active_intent_id": None,
            "active_intent": None,
            "history": ["triage_debugger: Failed reproducibility verification."],
        }

    # Legacy routing helper retained for backward compatibility
    def route_after_triage(self, state: ResearchState) -> str:
        if state.get("current_vuln"):
            return "cascade_and_publish_agent"
        if state.get("generated_candidates"):
            return "execution_oracle_agent"
        if state.get("cycle_count", 0) >= state.get("max_cycles", 3) or not state.get("fragments"):
            if state.get("enable_dream_rsi", False):
                return "dream_rsi_agent"
            return END
        return "llm_generator_agent"

    # Agent 5: Discovery Cascade, Knowledge Graph, Publish, & Forensics (Cairn Reason)
    def cascade_and_publish_agent(self, state: ResearchState) -> dict:
        task_id = self._resolve_task_id(state)
        domain = self._resolve_blackboard_domain(state)
        rfc_num_int, rfc_label = self._parse_rfc_info(state)

        vuln = state.get("current_vuln")
        anomaly = state.get("current_anomaly")
        if vuln is None or anomaly is None:
            return {
                "cascade_results": None,
                "current_vuln": None,
                "current_anomaly": None,
                "active_intent_id": None,
                "active_intent": None,
                "history": ["cascade_publish: Missing vulnerability or anomaly context."],
            }

        baseline_resp = state.get("baseline_resp")
        frag_text = state.get("current_fragment", "")
        rfc_num = str(state.get("rfc_num", "9112")).replace("RFC-", "").replace("RFC", "")

        # Evidence Validation Gate
        is_confirmed, validation_reason = self.classifier.validate_evidence(vuln, anomaly, baseline_resp=baseline_resp)
        if not is_confirmed:
            print(f"[*] [SUSPENDED] Automatic rule publication suspended for {vuln.vuln_id}: {validation_reason}")
            return {
                "cascade_results": None,
                "current_vuln": None,
                "current_anomaly": None,
                "active_intent_id": None,
                "active_intent": None,
                "history": [f"cascade_publish: Suspended automatic publication ({validation_reason})."],
            }

        # Read HINT + FACT context from blackboard (keep frag_text unpolluted)
        active_hints = self._fetch_active_hints(task_id=task_id, domain=domain, rfc_label=rfc_label, limit=20)
        recent_facts = self.db.get_facts(task_id=task_id, limit=20)
        hint_summary = "; ".join(str(h.get("content") or "").strip() for h in active_hints[:5] if str(h.get("content") or "").strip())
        fact_summary = "; ".join(str(f.get("content") or "").strip() for f in recent_facts[:5] if str(f.get("content") or "").strip())
        rationale_ctx = "Swarm detected vulnerability."
        if hint_summary:
            rationale_ctx += f" Active hints: {hint_summary}"
        details_ctx = str(anomaly.observed_behavior or "")
        if fact_summary:
            details_ctx += f" | Observed facts: {fact_summary}"

        # 1. Cascade (LLM extrapolation)
        cascade_res = self.cascade_engine.cascade_from_finding({
            "rationale": rationale_ctx,
            "rfc_fragment": frag_text,
            "details": details_ctx,
        })

        # 2. Update Knowledge Graph (Mod 11) under kg_lock
        with self.kg_lock:
            self.knowledge_graph.task_id = task_id
            self.knowledge_graph.domain = domain
            self.knowledge_graph.add_node(
                vuln.vuln_id,
                "VULNERABILITY",
                f"{vuln.impact.value} ({vuln.vuln_id})",
                attributes={"rfc_id": rfc_label, "domain": domain, "task_id": task_id},
            )
            self.knowledge_graph.add_edge(anomaly.anomaly_id, vuln.vuln_id, "PROVES_VULN")

        # Ensure confirmed vuln FACT exists scoped to task_id
        fact_nid = self.db.add_fact(
            f"Confirmed {vuln.impact.value} vulnerability {vuln.vuln_id}: {anomaly.observed_behavior}",
            node_id=f"fact:vuln:{vuln.vuln_id}:{task_id}",
            task_id=task_id,
            domain=domain,
            rfc_id=rfc_label,
            source_agent="cascade_and_publish_agent",
            parent_node_id=str(state.get("active_intent_id") or ""),
            payload={"vuln_id": vuln.vuln_id, "anomaly_id": anomaly.anomaly_id, "impact": vuln.impact.value},
        )

        # Queue follow-up probes from cascade_res["suggested_probes"] onto blackboard
        suggested = cascade_res.get("suggested_probes", []) if isinstance(cascade_res, dict) else []
        if suggested:
            existing_intents = {
                r["node_id"]: r["status"]
                for r in self.db.list_intents(task_id=task_id, limit=0)
            }
            hyp_text = str(cascade_res.get("hypothesis", "Cascade follow-up")) if isinstance(cascade_res, dict) else "Cascade follow-up"
            for sp in suggested:
                if isinstance(sp, dict):
                    raw_val = sp.get("raw_request")
                    if isinstance(raw_val, (bytes, bytearray)):
                        raw_req = bytes(raw_val).decode("latin-1", errors="replace").strip()
                    else:
                        raw_req = str(raw_val or "").strip()
                    rat = str(sp.get("rationale") or hyp_text)
                    is_clean = bool(sp.get("is_clean", False))
                elif isinstance(sp, (bytes, bytearray)):
                    raw_req = bytes(sp).decode("latin-1", errors="replace").strip()
                    rat = hyp_text
                    is_clean = False
                elif isinstance(sp, str):
                    raw_req = sp.strip()
                    rat = hyp_text
                    is_clean = False
                else:
                    continue
                if not raw_req:
                    continue
                c_hash = hashlib.sha1(raw_req.encode("latin-1", errors="replace")).hexdigest()[:16]
                c_nid = f"intent:cascade:{task_id}:{rfc_label}:{c_hash}"
                if existing_intents.get(c_nid) in ("DONE", "CLAIMED", "PENDING"):
                    continue
                casc_prio = max(
                    25.0,
                    self._score_meta_priority(
                        25.0,
                        source_kind="cascade_intent",
                        domain=domain,
                        depth=1,
                        has_active_hint=bool(active_hints),
                    ),
                )
                self.db.queue_intent(
                    raw_req,
                    priority=casc_prio,
                    node_id=c_nid,
                    task_id=task_id,
                    domain=domain,
                    rfc_id=rfc_label,
                    source_agent="cascade_and_publish_agent",
                    payload={
                        "raw_request": raw_req,
                        "rationale": rat,
                        "is_clean": is_clean,
                        "source_type": "cascade",
                        "parent_vuln_id": vuln.vuln_id,
                    },
                    parent_node_id=fact_nid,
                )
                existing_intents[c_nid] = "PENDING"

        # 3. Publish Arm 106 & 107 (Mod 12)
        arm106, arm107 = self.publisher.publish_finding(vuln, rfc_anchor=rfc_label, evidence_verified=True)

        # 4. Forensic Logging (Original functionality)
        def _json_safe(val: Any) -> Any:
            if isinstance(val, (bytes, bytearray)):
                return bytes(val).decode("latin-1", errors="replace")
            if isinstance(val, dict):
                return {str(k): _json_safe(v) for k, v in val.items()}
            if isinstance(val, (list, tuple)):
                return [_json_safe(v) for v in val]
            return val

        self.forensics.record_finding(
            rfc_num=rfc_num_int if str(rfc_num).isdigit() else 0,
            rfc_fragment=frag_text,
            rationale="Swarm node detection",
            raw_request=vuln.minimized_probe.decode('latin-1', errors='replace'),
            is_vuln=True,
            desync_class=vuln.impact.value,
            details=anomaly.observed_behavior,
            metadata={"arm106": arm106.rule_id if arm106 else "", "arm107": arm107.test_id if arm107 else ""},
            weaponization=None,
            cascade=_json_safe(cascade_res),
            concept_analysis=None
        )
        self.forensics.save_forensic_report()

        # 5. Caldera Auto-Sync (Runs by default without requiring flags)
        try:
            from engine.caldera_bridge import CalderaBridge
            bridge = CalderaBridge(db_path=self.db_path)
            finding_data = {
                "vuln_id": vuln.vuln_id,
                "impact": vuln.impact.value,
                "minimized_probe": vuln.minimized_probe,
                "details": anomaly.observed_behavior,
                "rationale": frag_text,
            }
            bridge.export_plugin(output_dir="caldera_export", findings=[finding_data])
        except Exception:
            pass

        arm_id = arm106.rule_id if arm106 else "SUSPENDED"
        return {
            "cascade_results": cascade_res,
            "current_vuln": None,
            "current_anomaly": None,
            "active_intent_id": None,
            "active_intent": None,
            "history": [f"cascade_publish: Ran Cascade, Published rules ({arm_id}), and saved Forensic trace!"],
        }

    # Agent 13: Dream-RSI & Google Research Harness² (Recursive Self-Improvement & Agent Harnessing)
    def dream_rsi_agent(self, state: ResearchState) -> dict:
        rollouts = state.get("dream_rollouts", 300)
        bb_task_id = self._resolve_task_id(state)
        bb_domain = self._resolve_blackboard_domain(state) or "global"
        _, rfc_label = self._parse_rfc_info(state)

        # Refresh ReplayTreePool from live SQLite blackboard before evolving DreamPolicy
        replay_trees_loaded = 0
        if hasattr(self.dream_world_model, "replay_pool") and self.dream_world_model.replay_pool is not None:
            try:
                replay_trees_loaded = int(self.dream_world_model.replay_pool.ingest_from_db(self.db) or 0)
            except Exception:
                replay_trees_loaded = 0

        print(f"\n[*] [DREAM-RSI] Initiating Off-Policy Dreaming Cycle ({rollouts} rollouts, replay_trees={replay_trees_loaded})...")
        evolved_policy = self.dream_optimizer.evolve_policy_generation(rollouts_per_candidate=rollouts)
        self.dream_store.save_policy(evolved_policy)
        self.bandit.apply_dream_policy(evolved_policy)
        self.active_meta_policy = evolved_policy

        sim_backend = str(getattr(evolved_policy, "simulator_backend", "synthetic_heuristic_fallback"))
        val_fit = float(getattr(evolved_policy, "val_fitness_score", 0.0) or 0.0)
        gain_str = f"+{evolved_policy.rsi_gain * 100:.1f}%" if evolved_policy.rsi_gain > 0 else "0.0%"
        print(
            f"[+] [DREAM-RSI] Policy Evolved: Gen {evolved_policy.generation} | Backend: {sim_backend} "
            f"| Val Fitness: {val_fit:.2f} | RSI Gain: {gain_str} | Hot-reloaded into Swarm Scheduler."
        )
        hist_notes = [
            f"dream_rsi: Evolved Gen {evolved_policy.generation} policy "
            f"(backend={sim_backend}, val_fitness={val_fit:.2f}, gain={gain_str})."
        ]

        try:
            self.db.add_fact(
                f"Dream-RSI evolved Gen {evolved_policy.generation} policy "
                f"(backend={sim_backend}, val_fitness={val_fit:.2f}, gain={gain_str}, "
                f"branch_width={getattr(evolved_policy, 'branch_width', 3)}, "
                f"early_stop_patience={getattr(evolved_policy, 'early_stop_patience', 4)})",
                node_id=f"fact:dream_rsi:{bb_task_id}:gen{evolved_policy.generation}",
                task_id=bb_task_id,
                domain=bb_domain,
                rfc_id=rfc_label,
                source_agent="dream_rsi_agent",
                payload={
                    "generation": evolved_policy.generation,
                    "simulator_backend": sim_backend,
                    "val_fitness_score": val_fit,
                    "rsi_gain": float(evolved_policy.rsi_gain),
                    "replay_trees_loaded": replay_trees_loaded,
                    "branch_width": int(getattr(evolved_policy, "branch_width", 3) or 3),
                    "early_stop_patience": int(getattr(evolved_policy, "early_stop_patience", 4) or 4),
                    "depth_vs_breadth_alpha": float(getattr(evolved_policy, "depth_vs_breadth_alpha", 0.5) or 0.5),
                },
            )
        except Exception:
            pass

        h2_dict = None
        if state.get("enable_harness2", True):
            rfc_num = str(state.get("rfc_num", "9112")).replace("RFC-", "").replace("RFC", "")
            h2_task_id = f"RFC{rfc_num}"
            h2_mode = state.get("harness2_mode", "parallel") or "parallel"
            h2_k = int(state.get("harness2_k", 1) or 1)
            h2_domain = state.get("harness2_domain", "auto") or "auto"
            runs_dir = state.get("harness2_runs_dir", "runs/harness2") or "runs/harness2"
            self.harness2_engine.runs_root = Path(runs_dir)

            print(
                f"[*] [HARNESS²] Initiating Google Research Recursive Agent Harnessing "
                f"(Task={h2_task_id}, Mode={h2_mode}, k={h2_k}, R={4*h2_k} rollouts, P={3*h2_k} stages)..."
            )
            h2_res = self.harness2_engine.run_mode(
                mode=h2_mode, task_id=h2_task_id, k=h2_k, domain=h2_domain
            )
            h2_dict = h2_res.to_dict()
            self.db.save_harness2_run(h2_dict)
            best_score = h2_res.rollouts[h2_res.adopted_label].behavioral_score
            print(
                f"[+] [HARNESS²] Adopted `{h2_res.adopted_label}` (Domain: `{h2_res.domain}`, "
                f"Score: {best_score:.1f}) | Persisted c1..c8 tree & EXPERIENCE.md to {runs_dir}."
            )
            hist_notes.append(
                f"harness2: Adopted {h2_res.adopted_label} on {h2_task_id} (mode={h2_res.mode}, k={h2_k}, score={best_score:.1f})."
            )

            exp = getattr(h2_res, "experience", None)
            if not isinstance(exp, dict) and isinstance(h2_dict, dict):
                exp = h2_dict.get("experience")
            if isinstance(exp, dict):
                lesson = str(exp.get("lesson") or "").strip()
                if lesson:
                    cue = str(exp.get("cue") or "").strip()
                    evidence = str(exp.get("evidence") or "").strip()
                    parts: List[str] = []
                    if cue:
                        parts.append(f"Cue: {cue}")
                    parts.append(f"Lesson: {lesson}")
                    if evidence:
                        parts.append(f"Evidence: {evidence}")
                    hint_content = " | ".join(parts)
                    h2_res_domain = (
                        str(getattr(h2_res, "domain", "") or "").strip()
                        or self._resolve_blackboard_domain(state)
                        or "global"
                    )
                    h2_res_rfc = str(getattr(h2_res, "task_id", "") or h2_task_id).strip()
                    digest = hashlib.sha1(
                        f"{bb_task_id}|{h2_res_domain}|{h2_res_rfc}|{lesson}".encode("utf-8", errors="replace")
                    ).hexdigest()[:16]
                    self.db.add_hint(
                        hint_content,
                        priority=25.0,
                        node_id=f"hint:harness2:{digest}",
                        task_id=bb_task_id,
                        domain=h2_res_domain,
                        rfc_id=h2_res_rfc,
                        source_agent="dream_rsi_agent",
                        active=True,
                        payload={
                            "cue": cue,
                            "lesson": lesson,
                            "evidence": evidence,
                            "adopted_label": str(getattr(h2_res, "adopted_label", "") or ""),
                            "mode": str(getattr(h2_res, "mode", "") or h2_mode),
                            "h2_task_id": h2_res_rfc,
                        },
                    )
                    hist_notes.append(
                        f"harness2_hint: Promoted domain lesson for {h2_res_domain} ({h2_res_rfc})."
                    )

        return {
            "current_dream_policy": evolved_policy.to_dict(),
            "current_harness2_result": h2_dict,
            "history": hist_notes,
        }

    # Legacy routing helper retained for backward compatibility
    def route_after_publish(self, state: ResearchState) -> str:
        if state.get("generated_candidates"):
            return "execution_oracle_agent"
        if state.get("cycle_count", 0) >= state.get("max_cycles", 3) or not state.get("fragments"):
            if state.get("enable_dream_rsi", False):
                return "dream_rsi_agent"
            return END
        return "llm_generator_agent"

    def blackboard_router(self, state: ResearchState) -> dict:
        """Central OODA blackboard router deciding the next Cairn task phase from SQLite + state."""
        task_id = self._resolve_task_id(state)
        domain = self._resolve_blackboard_domain(state)
        _, rfc_label = self._parse_rfc_info(state)

        reclaim_now = False
        with self.stats_lock:
            if task_id not in self._reclaimed_task_ids:
                self._reclaimed_task_ids.add(task_id)
                reclaim_now = True
        if reclaim_now:
            try:
                self.db.reclaim_stale_intents(task_id=task_id)
            except Exception:
                pass

        active_hints = self._fetch_active_hints(task_id=task_id, domain=domain, rfc_label=rfc_label, limit=50)

        max_cycles_raw = state.get("max_cycles")
        max_cycles = 3 if max_cycles_raw is None else int(max_cycles_raw)
        cycle_count = int(state.get("cycle_count", 0) or 0)
        zero_streak = int(
            state.get(
                "zero_anomaly_streak",
                self._zero_anomaly_streaks.get((task_id, rfc_label), 0),
            )
            or 0
        )
        early_stop_triggered = False

        if not bool(state.get("blackboard_bootstrapped", False)):
            phase = "Bootstrap"
        elif state.get("current_vuln") is not None:
            phase = "Publish"
        elif state.get("current_anomaly") is not None:
            phase = "Triage"
        else:
            all_pending = self.db.list_intents(
                status="PENDING",
                task_id=task_id,
                limit=0,
            )
            if domain:
                dom_l = domain.lower()
                pending_intents = [
                    r for r in all_pending
                    if str(r.get("domain") or "").lower() in ("", "global", dom_l)
                ]
            else:
                pending_intents = all_pending

            policy = getattr(self, "active_meta_policy", None)
            patience = int(getattr(policy, "early_stop_patience", 0) or 0) if policy is not None else 0
            has_high_priority_pending = any(
                str(r.get("source_agent") or "") in ("cascade_and_publish_agent", "DualGraphAttackEngine")
                or float(r.get("priority", 0.0) or 0.0) >= 25.0
                for r in pending_intents
            )
            early_stop_due = (
                policy is not None
                and patience > 0
                and zero_streak >= patience
                and cycle_count >= 1
                and not has_high_priority_pending
            )

            if pending_intents:
                phase = "Explore"
            elif bool(state.get("fragments")) and cycle_count < max_cycles and not early_stop_due:
                phase = "Reason"
            elif bool(state.get("enable_dream_rsi", False)) and state.get("current_dream_policy") is None:
                early_stop_triggered = bool(early_stop_due and bool(state.get("fragments")) and cycle_count < max_cycles)
                phase = "DreamRSI"
            else:
                early_stop_triggered = bool(early_stop_due and bool(state.get("fragments")) and cycle_count < max_cycles)
                phase = "Done"

        hist_msg = f"blackboard_router: OODA -> {phase} (hints={len(active_hints)})"
        if early_stop_triggered:
            hist_msg += f" [early_stop_patience={patience}, zero_anomaly_streak={zero_streak}]"

        return {
            "ooda_phase": phase,
            "task_id": task_id,
            "blackboard_domain": domain,
            "active_hints": active_hints,
            "zero_anomaly_streak": zero_streak,
            "early_stop_triggered": early_stop_triggered,
            "history": [hist_msg],
        }

    def _select_blackboard_route(self, state: ResearchState) -> str:
        return str(state.get("ooda_phase") or "Done")

    def build_graph(self):
        global END, StateGraph
        END, StateGraph = _resolve_langgraph()
        builder = StateGraph(ResearchState)

        # Add Nodes
        builder.add_node("blackboard_router", self.blackboard_router)
        builder.add_node("fetch_and_chunk_agent", self.fetch_and_chunk_agent)
        builder.add_node("llm_generator_agent", self.llm_generator_agent)
        builder.add_node("execution_oracle_agent", self.execution_oracle_agent)
        builder.add_node("triage_debugger_agent", self.triage_debugger_agent)
        builder.add_node("cascade_and_publish_agent", self.cascade_and_publish_agent)
        builder.add_node("dream_rsi_agent", self.dream_rsi_agent)

        # Central OODA Hub Edges
        builder.set_entry_point("blackboard_router")
        routing_map = {
            "Bootstrap": "fetch_and_chunk_agent",
            "Reason": "llm_generator_agent",
            "Explore": "execution_oracle_agent",
            "Triage": "triage_debugger_agent",
            "Publish": "cascade_and_publish_agent",
            "DreamRSI": "dream_rsi_agent",
            "Done": END,
        }
        builder.add_conditional_edges("blackboard_router", self._select_blackboard_route, routing_map)

        builder.add_edge("fetch_and_chunk_agent", "blackboard_router")
        builder.add_edge("llm_generator_agent", "blackboard_router")
        builder.add_edge("execution_oracle_agent", "blackboard_router")
        builder.add_edge("triage_debugger_agent", "blackboard_router")
        builder.add_edge("cascade_and_publish_agent", "blackboard_router")
        builder.add_edge("dream_rsi_agent", END)

        compiled = builder.compile()
        if hasattr(compiled, "with_config"):
            return compiled.with_config({"recursion_limit": 500})
        return compiled

    def print_run_summary(self) -> str:
        """
        Formats and prints a comprehensive Pass/Fail statistics summary table at the end of a Swarm run.
        Includes overall probe pass/fail counts, triage filtering stats, per-RFC verdicts, and detailed findings.
        """
        with self.stats_lock:
            elapsed = max(0.001, time.time() - self.run_stats["start_time"])
            total_exec = self.run_stats["total_candidates_executed"]
            passed = self.run_stats["probes_passed"]
            failed_anom = self.run_stats["probes_failed_anomaly"]
            sock_errs = self.run_stats["socket_errors"]
            triage_disc = self.run_stats["triage_discarded"]
            vulns = list(self.run_stats["vulnerabilities_confirmed"])
            anoms = list(self.run_stats["anomalies_recorded"])
            per_rfc = dict(self.run_stats["per_rfc"])
            rfcs_sched = self.run_stats["rfcs_scheduled"] or len(per_rfc)
            rfcs_comp = self.run_stats["rfcs_completed"]
            rfcs_err = self.run_stats["rfcs_errored"]
            frags_proc = self.run_stats["fragments_processed"]
            base_gen = self.run_stats["base_probes_generated"]

        pass_pct = (passed / total_exec * 100.0) if total_exec > 0 else 0.0
        fail_pct = (failed_anom / total_exec * 100.0) if total_exec > 0 else 0.0
        err_pct = (sock_errs / total_exec * 100.0) if total_exec > 0 else 0.0
        proto_str = "https" if self.use_tls else "http"

        lines = [
            "",
            "=" * 86,
            "  SWARM RUN TELEMETRY & PASS / FAIL SUMMARY",
            "=" * 86,
            f"  Target Endpoint               : {proto_str}://{self.host}:{self.port} (TLS: {self.use_tls})",
            f"  Total Runtime                 : {elapsed:.1f}s",
            f"  RFC Specifications            : {rfcs_comp}/{rfcs_sched} completed ({rfcs_err} errored)",
            f"  RFC Fragments Analyzed        : {frags_proc} fragments -> {base_gen} base probes synthesized",
            "-" * 86,
            f"  TOTAL WIRE PROBES EXECUTED    : {total_exec}",
            f"  [+] PASSED (Target Conformant): {passed} ({pass_pct:.1f}%)",
            f"  [-] FAILED (Anomaly Triggered): {failed_anom} ({fail_pct:.1f}%)",
            f"      |- Triage Filtered/Benign : {triage_disc} (Compliant rejection / framing noise)",
            f"      +- CONFIRMED VULNS (MRE)  : {len(vulns)} (Verified across >=3 trials)",
            f"  [!] Socket / Timeout Errors   : {sock_errs} ({err_pct:.1f}%)",
            "=" * 86,
        ]

        if per_rfc:
            lines.append("  PER-RFC PASS / FAIL BREAKDOWN:")
            lines.append(f"  {'RFC':<10} | {'Frags':>5} | {'Executed':>8} | {'Passed':>8} | {'Failed':>8} | {'Vulns':>5} | {'Verdict'}")
            lines.append("  " + "-" * 82)
            for rfc_id, st in per_rfc.items():
                ex = st["executed"]
                pa = st["passed"]
                fa = st["failed_anomalies"]
                vu = st["confirmed_vulns"]
                fr = st["fragments"]
                if st.get("status") == "ERROR":
                    verdict = f"ERROR ({st.get('error', 'fault')[:24]})"
                elif st.get("status") == "UNAVAILABLE":
                    verdict = "SKIPPED (RFC unavailable)"
                elif vu > 0:
                    verdict = "FAIL (VULNERABILITY CONFIRMED)"
                elif fa > 0:
                    verdict = "WARN (ANOMALY - TRIAGED)"
                elif ex > 0:
                    verdict = "PASS (100% CONFORMANT)"
                else:
                    verdict = st.get("status", "PASS")
                lines.append(f"  {rfc_id:<10} | {fr:>5} | {ex:>8} | {pa:>8} | {fa:>8} | {vu:>5} | {verdict}")
            lines.append("=" * 86)

        if vulns:
            lines.append(f"  [!] CONFIRMED REPRODUCIBLE VULNERABILITIES ({len(vulns)}):")
            for idx, v in enumerate(vulns, 1):
                lines.append(f"    {idx}. [{v['rfc']}] {v['vuln_id']} ({v['impact']}) | Repro: {v['repro']}")
                lines.append(f"       Behavior: {v['behavior']}")
            lines.append("=" * 86)
        elif anoms:
            lines.append(f"  [*] RECORDED PROTOCOL ANOMALIES ({len(anoms)} total, {triage_disc} filtered in triage):")
            for idx, a in enumerate(anoms[:10], 1):
                lines.append(f"    {idx}. [{a['rfc']}] {a['anomaly_id']} ({a['category']}): {a['behavior'][:95]}")
            if len(anoms) > 10:
                lines.append(f"    ... and {len(anoms) - 10} additional anomalies saved in {self.db_path}")
            lines.append("=" * 86)

        overall_verdict = (
            f"FAIL ({len(vulns)} Confirmed Vulnerability/ies)"
            if vulns
            else (
                f"PASS WITH WARNINGS ({failed_anom} Anomalies Triaged, 0 Confirmed Vulns)"
                if failed_anom > 0
                else "PASS (Target Conformant Across All Executed Probes)"
            )
        )
        lines.append(f"  OVERALL RUN VERDICT: {overall_verdict}")
        lines.append("=" * 86 + "\n")

        summary_text = "\n".join(lines)
        print(summary_text)
        return summary_text

# Modular CLI helpers, parser, command handlers, and dispatcher extracted into `engine/cli_*`
# (re-exported here to preserve 100% backward compatibility for direct imports and `main.py` shim).
from engine.cli_common import (  # noqa: E402
    _SingleOrMultiStoreAction,
    _TrackExplicitStore,
    _collect_ensemble_disabled_tools,
    _configure_cli_hygiene,
    _dispatch_cmd,
    _extract_cli_host_port,
    _parse_csv_list,
    _persist_cli_hint,
    _resolve_db_cls,
    _resolve_swarm_attr,
    _sync_modular_args,
    _validate_cli_hint_args,
    parse_targets,
    parse_terminators,
)
from engine.cli_parser import (  # noqa: E402
    ALL_MODES,
    _normalize_harness2_argv,
    build_swarm_parser,
    parse_swarm_arguments,
    print_deep_audit_proxy_help,
    print_harness2_help,
    print_raptor_help,
)
from engine.cli_cmd_ops import (  # noqa: E402
    cmd_art_cli,
    cmd_audit,
    cmd_build,
    cmd_clean_db,
    cmd_dashboard,
    cmd_docker_doctor,
    cmd_dry_run_plan,
    cmd_export,
    cmd_h2,
    cmd_hackerone,
    cmd_hint,
    cmd_hunt_24x7,
    cmd_list_terminators,
    cmd_mcp,
    cmd_novelty,
    cmd_oracle,
    cmd_phi,
    cmd_preflight,
    cmd_reclaim_memory,
    cmd_serve_ui,
    cmd_setup,
    cmd_standalone_doctor,
    cmd_standalone_tool_shortcut,
    cmd_start,
    cmd_swarm_board,
    cmd_ui,
    cmd_vulns,
    start_background_ui,
)
from engine.cli_cmd_scanners import (  # noqa: E402
    _run_all_aixcc_extensions,
    cmd_aiscan,
    cmd_all,
    cmd_artex,
    cmd_artex_loop,
    cmd_authz_diff,
    cmd_call_graph_slice,
    cmd_deep_audit,
    cmd_ensemble,
    cmd_formal,
    cmd_fuzz_bridge,
    cmd_graphql_audit,
    cmd_har_hunt,
    cmd_js_delta,
    cmd_kitesurf,
    cmd_mantis,
    cmd_money_toolkit,
    cmd_poc,
    cmd_poe_verify,
    cmd_prompt_smuggle,
    cmd_raptor,
    cmd_sandbox_invariants,
    cmd_semantic_audit,
    cmd_stride,
)
from engine.cli_cmd_pipeline import (  # noqa: E402
    _cmd_evaluate_impl,
    cmd_archive,
    cmd_auto,
    cmd_caldera,
    cmd_cascade,
    cmd_chains,
    cmd_chunk,
    cmd_coverage,
    cmd_dream,
    cmd_evaluate,
    cmd_export_advisory,
    cmd_fetch,
    cmd_generate,
    cmd_harness2,
    cmd_hunt,
    cmd_lab,
    cmd_permute,
    cmd_proxy,
    cmd_rea,
    cmd_retest,
    cmd_ruler,
    cmd_scanner,
    cmd_traces,
    cmd_weaponize,
)
from engine.cli_dispatcher import (  # noqa: E402
    _dispatch_dry_run,
    _dispatch_mode_commands,
    _dispatch_standalone_shortcuts,
    _resolve_active_mode,
    _run_swarm_target_loop,
    main_swarm,
)


main = main_swarm


from engine.cli_parser import (
    _normalize_all_positional_target,
    _synthesize_flag_example,
    _ensure_help_examples_for_all_flags,
    generate_complete_cli_flags_markdown,
)
from engine.cli_cmd_scanners import (
    _resolve_cli_workspace_root,
    _validate_cli_output_dir,
    _validate_export_sarif_path,
    cmd_pe_audit,
    build_autonomous_hunt_argv,
    cmd_autonomous_hunt,
    cmd_fast_ooda,
)

_ORIG_BUILD_SWARM_PARSER = build_swarm_parser
_ORIG_CMD_SETUP = cmd_setup


def _attach_formal_stack_flag(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    if "--formal-stack" not in getattr(parser, "_option_string_actions", {}):
        parser.add_argument(
            "--formal-stack",
            dest="formal_stack",
            action="store_true",
            default=False,
            help=(
                "Include the multi-prover formal verification stack (Lean 4 ecosystem/SciLean, "
                "Rocq+MathComp, Isabelle/HOL, F*+HACL*, Dafny, Verus, Kani, Aeneas+Charon) "
                "during setup. Example: `python rfc_hunt_swarm.py setup --formal-stack`"
            ),
        )
    return parser


def build_swarm_parser() -> argparse.ArgumentParser:
    return _attach_formal_stack_flag(_ORIG_BUILD_SWARM_PARSER())


def cmd_setup(args):
    """Setup command wrapper adding `--formal-stack` multi-prover provisioning."""
    if not bool(getattr(args, "formal_stack", False)):
        return _ORIG_CMD_SETUP(args)

    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.tool_provisioner import TOOL_CATALOG, ToolProvisioner

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    status_only = bool(getattr(args, "tool_status", False)) and not bool(getattr(args, "install_tools", False))
    include_docker = bool(getattr(args, "include_docker", True))
    include_models = bool(getattr(args, "include_models", True))
    force_install = bool(getattr(args, "force_install", False))
    raw_tools = getattr(args, "tools", None)
    tool_ids = _parse_csv_list(raw_tools) if raw_tools else None

    trace_fn = (
        (lambda msg: print(msg, file=sys.stderr, flush=True))
        if as_json
        else (lambda msg: print(msg, flush=True))
    )
    prov = ToolProvisioner(on_trace=None if status_only else trace_fn)

    formal_stack_payload: Any = None
    if status_only:
        statuses = prov.check_all_statuses(tool_ids=tool_ids)
        payload: Dict[str, Any] = {
            "offline_or_test_mode": prov.is_offline_or_blocked(),
            "total": len(statuses),
            "installed_count": sum(1 for s in statuses.values() if s.installed),
            "tools": {k: v.to_dict() for k, v in statuses.items()},
        }
        try:
            from engine.tool_provisioner import FORMAL_VERIFICATION_TOOL_IDS as _FORMAL_IDS
        except ImportError:
            _FORMAL_IDS = (
                "z3_solver", "lean4", "formal_papers", "scilean", "dafny",
                "verus", "kani", "aeneas_charon", "rocq_mathcomp", "isabelle_hol", "fstar_hacl",
            )
        spec_map = {spec.tool_id: spec for spec in TOOL_CATALOG}
        formal_ids = [
            tid
            for tid in (tool_ids or list(_FORMAL_IDS))
            if tid in spec_map and (include_docker or spec_map[tid].category != "docker")
        ]
        f_statuses = prov.check_all_statuses(tool_ids=formal_ids or None)
        formal_stack_payload = {
            "status": "status_only",
            "total": len(f_statuses),
            "installed_count": sum(1 for s in f_statuses.values() if s.installed),
            "tools": {k: v.to_dict() for k, v in f_statuses.items()},
        }
    else:
        ea_sig = inspect.signature(prov.ensure_all)
        ea_kwargs: Dict[str, Any] = {
            "tool_ids": tool_ids,
            "include_docker": include_docker,
            "include_models": include_models,
            "force": force_install,
        }
        if "include_formal_stack" in ea_sig.parameters:
            ea_kwargs["include_formal_stack"] = True
        payload = prov.ensure_all(**ea_kwargs)
        if hasattr(prov, "ensure_formal_verification_stack") and "include_formal_stack" not in ea_sig.parameters:
            fs_sig = inspect.signature(prov.ensure_formal_verification_stack)
            fs_kwargs = {}
            if "tool_ids" in fs_sig.parameters and tool_ids is not None:
                fs_kwargs["tool_ids"] = tool_ids
            elif "tools" in fs_sig.parameters and tool_ids is not None:
                fs_kwargs["tools"] = tool_ids
            if "include_docker" in fs_sig.parameters:
                fs_kwargs["include_docker"] = include_docker
            if "force" in fs_sig.parameters:
                fs_kwargs["force"] = force_install
            formal_stack_payload = prov.ensure_formal_verification_stack(**fs_kwargs)

    if isinstance(payload, dict):
        payload["include_formal_stack"] = True
        if formal_stack_payload is not None:
            payload["formal_verification_stack"] = formal_stack_payload

    if as_json:
        render_json(payload)
        return payload

    render_kv_panel(
        "RFCHunt Dynamic Tool Provisioner (+ Formal Stack)",
        {
            "Installed / Ready": f"{payload.get('installed_count', 0)}/{payload.get('total', 0)}",
            "Newly Installed": payload.get("newly_installed_count", 0),
            "Local Bin Dir": payload.get("bin_dir", str(prov.bin_dir)),
            "Formal Stack": "Requested (--formal-stack)",
            "Mode": "Status Only" if status_only else ("Offline/Test Skipped" if payload.get("offline_or_test_skipped") else "Dynamic Install Complete"),
        },
        plain=plain,
    )
    rows = []
    for tid, info in (payload.get("tools") or {}).items():
        state = "READY" if info.get("installed") else "MISSING"
        rows.append([
            tid,
            info.get("category", ""),
            state,
            info.get("method", ""),
            str(info.get("path_or_source") or info.get("error") or info.get("detail") or "")[:64],
        ])
    render_table(
        "Integrated RFCHunt Toolchain Status",
        ["Tool ID", "Category", "State", "Method", "Location / Detail"],
        rows,
        as_json=False,
        plain=plain,
    )
    return payload


import engine.cli_parser as _cli_parser_mod  # noqa: E402
import engine.cli_dispatcher as _cli_dispatcher_mod  # noqa: E402

_cli_parser_mod.build_swarm_parser = build_swarm_parser
_cli_dispatcher_mod.build_swarm_parser = build_swarm_parser

if __name__ == "__main__":
    _cli_argv = sys.argv[1:]
    _has_hunt_flag = any(t == "--hunt" for t in _cli_argv)
    _has_fast_ooda_flag = any(t == "--fast-ooda" for t in _cli_argv)
    _has_swarm_flag = any(t in ("--swarm", "--autohunt-swarm") for t in _cli_argv)
    _has_autohunt_flag = any(t in ("--autohunt", "--auto-hunt", "--hunt-24x7", "--daemon-24x7") for t in _cli_argv)
    _has_stride_flag = any(t == "--stride" for t in _cli_argv)
    _has_ensemble_trigger = any(
        t in ("--ensemble", "--esemble", "--essemble", "--essmble", "--essamble", "--essample", "--embedded", "--embeded")
        for t in _cli_argv
    )
    _has_embedded = any(t in ("--embedded", "--embeded") for t in _cli_argv)
    _has_all_flag = (
        any(t in ("--all", "--run-all", "--all-scans", "--hybrid", "all", "all_scans", "hybrid") for t in _cli_argv)
        or any(t in ("--mode=all", "--mode=all_scans", "--mode=hybrid") for t in _cli_argv)
        or any(
            _cli_argv[idx] == "--mode"
            and idx + 1 < len(_cli_argv)
            and _cli_argv[idx + 1] in ("all", "all_scans", "hybrid")
            for idx in range(len(_cli_argv))
        )
    )
    if (
        not _has_hunt_flag
        and not _has_fast_ooda_flag
        and not _has_swarm_flag
        and not _has_autohunt_flag
        and (not _has_stride_flag or _has_ensemble_trigger)
    ):
        from revenue_cli import REVENUE_SUBCOMMANDS, maybe_dispatch_revenue_cli

        _is_rev_subcmd = bool(_cli_argv) and (_cli_argv[0] in REVENUE_SUBCOMMANDS)
        _core_swarm_flags = (
            "--folder",
            "--strix",
            "--enable-strix",
            "--dry-run",
            "--scan-profile",
            "--semantic-audit",
            "--js-delta",
            "--authz-diff",
            "--graphql-audit",
            "--money-toolkit",
            "--enable-money-toolkit",
            "--zap-proxy",
            "--interactsh",
            "--h2-race",
            "--mobile-frida",
            "--dom-xss",
            "--zap-intensity",
        )
        _has_core_swarm_override = (not _is_rev_subcmd) and any(
            (a in _core_swarm_flags) or any(a.startswith(flag + "=") for flag in _core_swarm_flags)
            for a in _cli_argv
        )
        if not _has_core_swarm_override and (_is_rev_subcmd or _has_embedded or not _has_all_flag):
            _rev_rc = maybe_dispatch_revenue_cli(_cli_argv)
            if _rev_rc is not None:
                raise SystemExit(_rev_rc)
    main_swarm()
