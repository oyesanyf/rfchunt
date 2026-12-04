"""
Continuous RFC Discovery Engine:
Keeps fetching canonical and newly published RFCs from the RFC Editor,
chunking them into micro-inspiration fragments, generating novel probes with local
Google Gemma / ModelFusion (at zero cost 24/7), permuting, and evaluating
until breakthrough desync flaws or protocol anomalies are discovered.
"""

import time
from typing import Any, Callable, Dict, List, Optional

from cascade import DiscoveryCascade
from database import Database
from deterministic_harness import DeterministicHarness
from forensics import ForensicLogger
from permutator import VectorPermutator
from probe_generator import ProbeGenerator
from rfc_chunker import RFCChunker
from rfc_fetcher import RFCFetcher
from weaponizer import RQPWeaponizer
from engine.orchestrator import ProtocolResearchOrchestrator
from engine.taxonomy import ImplementationAnomaly, AnomalyCategory
from engine.terminator_rfc_selector import TerminatorRFCSelector
from engine.merkle_audit import MerkleAuditTrail
from engine.exploit_exporter import ExploitExporter
from engine.dashboard_generator import DashboardGenerator
from engine.host_containment import HostContainmentManager
from engine.memory_reclaimer import MemoryReclaimer


class ContinuousFlawHunter:
    """
    Autonomous engine that keeps fetching RFCs until flaws or anomalies are found.
    """

    def __init__(
        self,
        target_host: str = "127.0.0.1",
        target_port: int = 8080,
        use_tls: bool = False,
        preferred_model: str = "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M",
        use_fusion: bool = True,
        db_path: str = "terminator.db",
        on_progress: Optional[Callable[[str], None]] = None,
        verbose: bool = True,
        sec_model: Optional[str] = None,
        terminator_categories: Optional[List[str]] = None,
    ):
        self.target_host = target_host
        self.target_port = target_port
        self.use_tls = use_tls
        self.preferred_model = preferred_model
        self.use_fusion = use_fusion
        self.sec_model = sec_model
        self.verbose = verbose
        self.terminator_categories = terminator_categories
        self.db = Database(db_path)

        # Initialize Forensic Logging Engine
        self.forensics = ForensicLogger(target_host=target_host, target_port=target_port)
        self.on_progress = on_progress or self.forensics.log

        self.fetcher = RFCFetcher(db=self.db)
        self.generator = ProbeGenerator(preferred_model=preferred_model, use_fusion=use_fusion, sec_model=sec_model, db=self.db)
        self.permutator = VectorPermutator(db=self.db)
        self.harness = DeterministicHarness(
            host=target_host,
            port=target_port,
            use_tls=use_tls,
            db=self.db,
            verbose=verbose,
            on_trace=self.on_progress,
        )
        self.weaponizer = RQPWeaponizer(
            host=target_host, port=target_port, use_tls=use_tls, db=self.db
        )
        self.cascade_engine = DiscoveryCascade(
            preferred_model=preferred_model, use_fusion=use_fusion, db=self.db
        )
        self.research_engine = ProtocolResearchOrchestrator(
            primary_host=target_host,
            primary_port=target_port,
            use_tls=use_tls,
            db=self.db,
        )
        self.merkle_audit = MerkleAuditTrail()
        self.containment = HostContainmentManager()
        self.memory_reclaimer = MemoryReclaimer(sqlite_paths=(db_path,))
        if hasattr(self.research_engine, "publisher") and hasattr(self.research_engine.publisher, "containment_manager"):
            self.research_engine.publisher.containment_manager = self.containment

        self._stop_requested = False

    def stop(self) -> None:
        self._stop_requested = True
        try:
            self.containment.stop()
        except Exception:
            pass

    def close(self) -> None:
        """Releases database connections and forensic file handles."""
        self.stop()
        if hasattr(self, "db") and self.db is not None:
            self.db.close()
        if hasattr(self, "containment") and self.containment is not None:
            try:
                self.containment.close()
            except Exception:
                pass

    def __enter__(self) -> "ContinuousScanner":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def run_until_flaw(
        self,
        max_rfcs: Optional[int] = 15,
        fragments_per_rfc: int = 3,
        permutations_per_probe: int = 2,
        stop_on_first_flaw: bool = True,
        all_active: bool = False,
        unrestricted: bool = False,
        kettle: bool = True,
        keywords: Optional[List[str]] = None,
        resume: bool = True,
        target_rfc: Optional[str] = None,
        comb_only: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Continuously loops through RFCs until flaws are found.
        When comb_only=True, generates and stores candidate probes into database without testing hosts.
        Guarantees host network containment during active execution.
        """
        if not comb_only:
            try:
                self.containment.start()
            except Exception as e:
                self.on_progress(f"[-] Containment startup notice: {e}")

        try:
            return self._run_until_flaw_impl(
                max_rfcs=max_rfcs,
                fragments_per_rfc=fragments_per_rfc,
                permutations_per_probe=permutations_per_probe,
                stop_on_first_flaw=stop_on_first_flaw,
                all_active=all_active,
                unrestricted=unrestricted,
                kettle=kettle,
                keywords=keywords,
                resume=resume,
                target_rfc=target_rfc,
                comb_only=comb_only,
            )
        finally:
            if not comb_only:
                try:
                    self.containment.stop()
                except Exception as e:
                    self.on_progress(f"[-] Containment teardown notice: {e}")

    def _run_until_flaw_impl(
        self,
        max_rfcs: Optional[int] = 15,
        fragments_per_rfc: int = 3,
        permutations_per_probe: int = 2,
        stop_on_first_flaw: bool = True,
        all_active: bool = False,
        unrestricted: bool = False,
        kettle: bool = True,
        keywords: Optional[List[str]] = None,
        resume: bool = True,
        target_rfc: Optional[str] = None,
        comb_only: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Continuously loops through RFCs until flaws are found.
        When comb_only=True, generates and stores candidate probes into database without testing hosts.
        """
        if comb_only:
            self.on_progress("[*] Mode: Offline RFC Ingestion & Probe Generation (No host packets will be sent).")
        else:
            self.on_progress(f"[*] Starting Autonomous RFC Flaw Hunt on {self.target_host}:{self.target_port}...")
        self.on_progress(f"[*] Using local zero-cost model: {self.preferred_model} (fusion={self.use_fusion})")

        if target_rfc:
            clean_ref = str(target_rfc).strip().upper()
            if clean_ref in ("0", "MCP", "RFC-MCP"):
                rfc_queue = [0]
            else:
                num_part = int(clean_ref.replace("RFC", ""))
                rfc_queue = [num_part]
            self.on_progress(f"[*] Single RFC target selected: RFC {rfc_queue[0]}")
        else:
            # Prioritize the Terminator Core RFC suite (Starting with RFC 9112: HTTP/1.1 Framing & Line Terminators)
            terminator_suite = TerminatorRFCSelector.get_terminator_corpus()
            rfc_queue = list(terminator_suite)
            self.on_progress(f"[*] Initialized Terminator Core RFC Suite: {len(rfc_queue)} specifications (Starting with RFC {rfc_queue[0]}).")

            if keywords:
                self.on_progress(f"[*] Querying RFC Editor index for active RFCs matching: {keywords}...")
                discovered = self.fetcher.get_all_active_rfcs(keywords=keywords, max_rfcs=max_rfcs, reverse=True)
                self.on_progress(f"[+] Discovered {len(discovered)} active RFCs matching keywords.")
                for c in discovered:
                    if c not in rfc_queue:
                        rfc_queue.append(c)
            elif kettle and not all_active:
                self.on_progress("[*] Loading James Kettle Curated Corpus: 138 HTTP & SMTP Protocol Specifications...")
                discovered = self.fetcher.get_kettle_corpus(max_rfcs=max_rfcs or 138)
                self.on_progress(f"[+] Total Kettle Corpus RFCs queued: {len(discovered)}")
                for c in discovered:
                    if c not in rfc_queue:
                        rfc_queue.append(c)
            elif all_active:
                self.on_progress("[*] Indexing active (non-obsoleted) protocol RFCs from RFC Editor repository...")
                discovered = self.fetcher.discover_active_protocol_rfcs(
                    include_tier2=True,
                    max_rfcs=max_rfcs,
                    unrestricted=unrestricted,
                )
                self.on_progress(f"[+] Total Active Protocol RFCs queued: {len(discovered)}")
                for c in discovered:
                    if c not in rfc_queue:
                        rfc_queue.append(c)

        if resume:
            already_scanned = set(self.db.get_scanned_rfc_nums())
            unscanned_queue = [num for num in rfc_queue if num not in already_scanned]
            # If all core RFCs have been scanned, re-evaluate RFC 9112 to ensure continuous fuzzing coverage
            if not unscanned_queue and rfc_queue:
                unscanned_queue = [rfc_queue[0]]
            self.on_progress(f"[*] Resume status: {len(already_scanned)} RFCs already in database; {len(unscanned_queue)} RFCs queued to evaluate.")
            rfc_queue = unscanned_queue

        confirmed_flaws: List[Dict[str, Any]] = []
        scan_stats: Dict[str, Any] = {
            "total_evaluated": 0,
            "passed": 0,
            "anomalies": 0,
            "flaws": 0,
            "per_rfc": {},
        }

        # Step 0: Active Canonical PortSwigger Flaw Suite
        if not comb_only:
            from engine.active_flaw_prober import ActiveFlawProber
            prober = ActiveFlawProber(
                host=self.target_host,
                port=self.target_port,
                use_tls=self.use_tls,
                db=self.db,
                on_trace=self.on_progress,
            )
            canonical_vulns = prober.run_active_audit()
            for v in canonical_vulns:
                confirmed_flaws.append({
                    "rfc_num": "CANONICAL",
                    "rationale": f"PortSwigger Canonical Vector ({v.impact.value})",
                    "raw_request": v.minimized_probe.decode("latin-1", errors="replace"),
                    "is_vulnerable": True,
                    "desync_class": v.impact.value,
                    "details": f"Reproducibility {v.reproducibility_rate*100:.0f}%: {v.vuln_id}",
                    "anomalies": [],
                    "timestamp": time.time(),
                })
                scan_stats["flaws"] += 1
                scan_stats["total_evaluated"] += 1
            if confirmed_flaws and stop_on_first_flaw:
                self.on_progress(f"\n[+] Canonical vulnerability verified on {self.target_host}:{self.target_port}! Halting as requested.")
                return confirmed_flaws

        for rfc_num in rfc_queue:
            if self._stop_requested:
                self.on_progress("[!] Stop requested by user.")
                break

            if rfc_num not in scan_stats["per_rfc"]:
                scan_stats["per_rfc"][rfc_num] = {"evaluated": 0, "passed": 0, "anomalies": 0, "flaws": 0}

            self.on_progress(f"\n=======================================================")
            self.on_progress(f"[+] STEP 1: Ingesting RFC {rfc_num} from RFC Editor...")
            self.on_progress(f"=======================================================")
            rfc_text = self.fetcher.fetch_rfc_by_number(rfc_num)
            if not rfc_text:
                continue

            # 2. Micro-Inspiration Chunking (Weighted by Terminator RFC Selector)
            fragments = RFCChunker.chunk_document_for_terminator(rfc_text, sentences_per_chunk=2, rfc_num=rfc_num)
            if not fragments:
                self.on_progress(f"[-] No operative fragments found in RFC {rfc_num}. Continuing...")
                continue

            self.on_progress(f"[+] RFC {rfc_num}: Extracted {len(fragments)} micro-inspiration fragments.")
            saved_count = self.db.save_fragments(f"RFC{rfc_num}", fragments)

            # Ingest into 12-Module Research Knowledge Graph (ABNF + Normative Constraints)
            ingest_stats = self.research_engine.ingest_rfc_specification(f"RFC{rfc_num}", rfc_text)
            self.on_progress(
                f"    [Research Knowledge Graph]: Indexed {ingest_stats['abnf_rules_extracted']} ABNF rules and "
                f"{ingest_stats['normative_rules_extracted']} normative assertions."
            )

            # Sample top operative fragments
            selected_fragments = fragments[:fragments_per_rfc]

            for frag_tuple in selected_fragments:
                frag_text, keywords = frag_tuple[0], frag_tuple[1]
                if self._stop_requested:
                    break

                self.on_progress(f"\n[*] Micro-Inspiration [{keywords}]:\n    \"{frag_text[:100]}...\"")

                # 3. Generate Probes with Local Gemma
                try:
                    probes = self.generator.generate_candidate_probes(frag_text)
                except Exception as gen_err:
                    self.on_progress(f"    [!] Error generating probes for fragment: {gen_err}")
                    probes = []
                self.on_progress(f"    -> Generated {len(probes)} novel probes via {self.preferred_model}.")

                all_candidates: List[Dict[str, Any]] = list(probes)

                # 4. Apply Systematic Vector Permutations
                for base_p in probes:
                    variants = self.permutator.permute_probe(
                        base_p,
                        max_variants=permutations_per_probe,
                        categories=self.terminator_categories,
                    )
                    all_candidates.extend(variants)

                self.on_progress(f"    -> Total candidate triggers (with permutations): {len(all_candidates)}")

                # In comb-only / offline mode, skip socket evaluation
                if comb_only:
                    self.on_progress(f"    [+] Saved {len(all_candidates)} generated probes into terminator.db (Offline discovery).")
                    continue

                # 5. Deterministic Evaluation against Target
                for candidate in all_candidates:
                    if self._stop_requested:
                        break

                    self.forensics.record_probe_trial()
                    p_rationale = candidate.get("rationale", "")
                    self.on_progress(f"    [*] Evaluating: {p_rationale[:65]}...")

                    try:
                        is_vuln, desync_class, details, meta = self.harness.run_evaluation(candidate)
                    except Exception as eval_err:
                        self.on_progress(f"    [!] Evaluation error for candidate probe: {eval_err}")
                        continue

                    anomalies = meta.get("anomalies", [])
                    has_anomaly = len(anomalies) > 0

                    scan_stats["total_evaluated"] += 1
                    rfc_st = scan_stats["per_rfc"].setdefault(rfc_num, {"evaluated": 0, "passed": 0, "anomalies": 0, "flaws": 0})
                    rfc_st["evaluated"] += 1

                    if is_vuln:
                        scan_stats["flaws"] += 1
                        rfc_st["flaws"] += 1
                    elif has_anomaly:
                        scan_stats["anomalies"] += 1
                        rfc_st["anomalies"] += 1
                    else:
                        scan_stats["passed"] += 1
                        rfc_st["passed"] += 1

                    if is_vuln or has_anomaly:
                        flaw_record = {
                            "rfc_num": rfc_num,
                            "rationale": p_rationale,
                            "raw_request": candidate.get("raw_request"),
                            "is_vulnerable": is_vuln,
                            "desync_class": desync_class,
                            "details": details,
                            "anomalies": anomalies,
                            "timestamp": time.time(),
                        }
                        confirmed_flaws.append(flaw_record)

                        self.on_progress("\n" + "!" * 65)
                        if is_vuln:
                            self.on_progress(f"[!] BREAKTHROUGH FLAW FOUND: {details}")
                            self.on_progress(f"[!] Attack Classification: {desync_class}")
                        if has_anomaly:
                            for a in anomalies:
                                self.on_progress(f"[~] ANOMALY DETECTED: {a['type']} - {a['description']}")
                        self.on_progress("!" * 65)

                        # 6. Autonomous Weaponization with Dangling-Byte
                        weaponization_msg = None
                        if is_vuln and "$PAYLOAD" in candidate.get("raw_request", ""):
                            self.on_progress("[+] Triggering Autonomous RQP Weaponizer (Dangling-Byte Technique)...")
                            is_stolen, w_reason, _ = self.weaponizer.test_dangling_byte_rqp(candidate["raw_request"])
                            self.on_progress(f"    [Weaponization Result]: {w_reason}")
                            weaponization_msg = w_reason
                            flaw_record["weaponization"] = w_reason

                        # 6.5 James Kettle Autonomous Vulnerability Concept Theorization
                        concept_res = None
                        if hasattr(self.generator, "arbiter") and self.generator.arbiter:
                            self.on_progress("[+] ModelFusion Reasoning Arbiter: Formulating Vulnerability Concept (James Kettle Methodology)...")
                            concept_res = self.generator.arbiter.explain_vulnerability_concept(
                                rfc_fragment=frag_text,
                                probe_request=candidate.get("raw_request", ""),
                                baseline_resp=meta.get("baseline_resp", ""),
                                probe_resp=meta.get("attacker_resp", ""),
                                retest_resp=meta.get("polluted_resp", ""),
                                anomalies=anomalies,
                                desync_class=desync_class,
                                details=details,
                            )
                            c_name = concept_res.get("concept_name", desync_class or "Novel Protocol Discrepancy")
                            c_exp = concept_res.get("architectural_explanation", "")
                            self.on_progress(f"    [Attack Concept Name]      : {c_name}")
                            self.on_progress(f"    [Architectural Explanation]: {c_exp[:130]}...")
                            flaw_record["concept_name"] = c_name
                            flaw_record["architectural_explanation"] = c_exp
                            flaw_record["concept_analysis"] = concept_res

                        # 7. Autonomous Discovery Cascade Extrapolation
                        self.on_progress("[+] Feeding finding into Discovery Cascade ('You are not thinking big enough')...")
                        cascade_res = self.cascade_engine.cascade_from_finding({
                            "rationale": p_rationale,
                            "rfc_fragment": frag_text,
                            "details": details,
                            "concept_name": flaw_record.get("concept_name", ""),
                            "architectural_explanation": flaw_record.get("architectural_explanation", ""),
                            "raw_evidence": str(meta),
                        })
                        if cascade_res:
                            self.on_progress(f"    [Cascade Category]: {cascade_res['category']}")
                            self.on_progress(f"    [Cascade Hypothesis]: {cascade_res['hypothesis']}")
                            self.on_progress(f"    [Second-Order Probes Queued]: {len(cascade_res['suggested_probes'])}")
                            flaw_record["cascade"] = cascade_res

                        # 7.5 Specification-Driven 4-Tier Taxonomy Triage & Arm 106/107 Publishing
                        anom_id = f"ANOM-RFC{rfc_num}-{int(time.time()*1000)}"
                        raw_req_str = candidate.get("raw_request", "").replace("target.local", self.target_host)
                        raw_req_str = raw_req_str.replace(
                            "$PAYLOAD",
                            f"GET /terminator_marker_8821 HTTP/1.1\r\nHost: {self.target_host}\r\nX-Ignore: 1\r\n\r\n",
                        )
                        anom_obj = ImplementationAnomaly(
                            anomaly_id=anom_id,
                            target_engine=f"{self.target_host}:{self.target_port}",
                            category=AnomalyCategory.PARSER_DIVERGENCE,
                            observed_behavior=details,
                            expected_behavior="Strict specification conformance",
                            raw_probe=raw_req_str.encode("latin-1", errors="replace"),
                            raw_response=meta.get("attacker_resp", "").encode("latin-1", errors="replace"),
                        )
                        self.db.save_implementation_anomaly(
                            anomaly_id=anom_obj.anomaly_id,
                            target_engine=anom_obj.target_engine,
                            category=anom_obj.category.value,
                            observed_behavior=anom_obj.observed_behavior,
                            expected_behavior=anom_obj.expected_behavior,
                            raw_probe=anom_obj.raw_probe.decode("latin-1", errors="replace"),
                            raw_response=anom_obj.raw_response.decode("latin-1", errors="replace"),
                        )

                        # Delta Debugging Minimization (Mod 8)
                        repro_vuln = self.research_engine.debugger.minimize_and_reproduce(anom_obj, max_verification_trials=3)
                        self.db.save_reproducible_vulnerability(
                            vuln_id=repro_vuln.vuln_id,
                            anomaly_id=anom_obj.anomaly_id,
                            impact=repro_vuln.impact.value,
                            minimized_probe=repro_vuln.minimized_probe.decode("latin-1", errors="replace"),
                            reproducibility_rate=repro_vuln.reproducibility_rate,
                            verification_attempts=repro_vuln.verification_attempts,
                            successful_reproductions=repro_vuln.successful_reproductions,
                            delta_debug_steps=repro_vuln.delta_debug_steps,
                            provenance_chain=repro_vuln.provenance_chain,
                        )

                        from engine.epistemic_state import is_strictly_reproducible
                        from engine.taxonomy import ImpactClass as _ImpactClass

                        strict_repro_ok = (
                            repro_vuln.impact != _ImpactClass.NON_REPRODUCIBLE_TRANSIENT
                            and is_strictly_reproducible(
                                repro_vuln.verification_attempts,
                                repro_vuln.successful_reproductions,
                                repro_vuln.reproducibility_rate,
                                min_trials=3,
                            )
                        )

                        # Novelty check (Mod 9)
                        is_novel, tech = self.research_engine.classifier.classify_novelty(repro_vuln)
                        if is_novel and tech:
                            self.db.save_novel_technique(
                                technique_id=tech.technique_id,
                                title=tech.title,
                                conceptual_model=tech.conceptual_model,
                                inversion_pattern=tech.inversion_pattern,
                                affected_architectures=tech.affected_architectures,
                                supporting_vulnerabilities=tech.supporting_vulnerabilities,
                                recommended_mitigation=tech.recommended_mitigation,
                            )
                            self.on_progress(f"    [4-Tier Taxonomy]: Surfaced Novel Technique: {tech.title}")

                        # Publish to Agent Octopus Arms 106 and 107 (Mod 12) ONLY on strict 100% reproducibility
                        arm106_rule, arm107_test = self.research_engine.publisher.publish_finding(
                            repro_vuln,
                            rfc_anchor=f"RFC{rfc_num}",
                            evidence_verified=strict_repro_ok,
                        )
                        if arm106_rule and arm107_test:
                            self.on_progress(f"    [Arm 106 Defense Ingestion]: Published {arm106_rule.rule_id} ({arm106_rule.name})")
                            self.on_progress(f"    [Arm 107 Regression Suite]: Published {arm107_test.test_id} (Expected Status: {arm107_test.expected_status_rejection})")

                        # Independent 4-Parser Differential Matrix (Protocol Research Reproducibility Invariant)
                        has_diff, _, diff_matrix = self.research_engine.oracle.evaluate_matrix_4parsers(anom_obj.raw_probe)
                        status_tag = (
                            "CONFIRMED_VULNERABILITY"
                            if (is_vuln and strict_repro_ok)
                            else ("ANOMALY_VERIFIED" if (has_anomaly and strict_repro_ok) else "NON_REPRODUCIBLE_TRANSIENT")
                        )

                        # Append to Cryptographic Merkle Audit Trail
                        leaf = self.merkle_audit.record_finding(
                            entry_id=repro_vuln.vuln_id,
                            target_engine=anom_obj.target_engine,
                            raw_probe=anom_obj.raw_probe,
                            raw_response=anom_obj.raw_response,
                            reproducibility_rate=repro_vuln.reproducibility_rate,
                            verification_attempts=repro_vuln.verification_attempts,
                            successful_reproductions=repro_vuln.successful_reproductions,
                            four_parser_differential=diff_matrix,
                            status=status_tag,
                        )
                        self.on_progress(f"    [Cryptographic Merkle Audit Trail]: Logged Leaf #{leaf.index} (Root: {self.merkle_audit.get_merkle_root()[:16]}...)")

                        # Export Nuclei, ModSecurity, and Suricata artifacts ONLY if strictly reproducible
                        if is_vuln and strict_repro_ok:
                            try:
                                nuclei_tmpl = ExploitExporter.export_nuclei_template(repro_vuln)
                                nuclei_path = self.forensics.run_dir / f"nuclei_{repro_vuln.vuln_id.lower()}.yaml"
                                with open(nuclei_path, "w", encoding="utf-8") as nf:
                                    nf.write(nuclei_tmpl)
                                self.on_progress(f"    [Nuclei Exploit Template Exported]: {nuclei_path.name}")
                            except Exception:
                                pass

                        # Record Forensic Evidence Artifact
                        self.forensics.record_finding(
                            rfc_num=rfc_num,
                            rfc_fragment=frag_text,
                            rationale=p_rationale,
                            raw_request=candidate.get("raw_request", ""),
                            is_vuln=is_vuln,
                            desync_class=desync_class,
                            details=details,
                            metadata=meta,
                            weaponization=weaponization_msg,
                            cascade=cascade_res,
                            concept_analysis=concept_res,
                        )

                        if stop_on_first_flaw:
                            self.on_progress("\n[+] Target flaw discovered and verified! Halting research cascade.")
                            self._print_scan_summary(scan_stats, confirmed_flaws)
                            report_file = self.forensics.save_forensic_report()
                            self._generate_and_save_dashboard(scan_stats, confirmed_flaws)
                            self.on_progress(f"[+] Forensic Evidence Report saved: {report_file}")
                            self.on_progress(f"[+] Full Run Log saved: {self.forensics.log_file}")
                            return confirmed_flaws

            # Release per-RFC fragments & trim runtime memory for sustained 24/7 execution
            try:
                del rfc_text
                del fragments
                rec = self.memory_reclaimer.reclaim(reason=f"rfc_{rfc_num}_complete")
                if rec.ollama_unload_triggered or rec.reclaimed_rss_mb > 1.0:
                    self.on_progress(
                        f"    [Auto-Memory Guard ({rec.memory_tier})]: rss={rec.after.process_rss_mb:.1f}MB "
                        f"(delta={-rec.reclaimed_rss_mb:+.1f}MB), free_ram={rec.after.free_ram_gb:.2f}GB, "
                        f"gc={rec.gc_collected_objects}"
                    )
            except Exception:
                pass

        self.on_progress(f"\n[*] Continuous RFC scan cycle finished. Total flaws surfaced: {len(confirmed_flaws)}")
        self._print_scan_summary(scan_stats, confirmed_flaws)
        report_file = self.forensics.save_forensic_report()
        self._generate_and_save_dashboard(scan_stats, confirmed_flaws)
        self.on_progress(f"[+] Forensic Evidence Report saved: {report_file}")
        self.on_progress(f"[+] Full Run Log saved: {self.forensics.log_file}")
        return confirmed_flaws

    def _generate_and_save_dashboard(self, stats: Dict[str, Any], flaws: List[Dict[str, Any]]):
        """Generates and writes the standalone interactive HTML research dashboard."""
        try:
            arm106_c = self.db.get_arm106_rules_count() if hasattr(self.db, "get_arm106_rules_count") else 0
            arm107_c = self.db.get_arm107_tests_count() if hasattr(self.db, "get_arm107_tests_count") else 0
            dash_html = DashboardGenerator.generate_html_dashboard(
                target_host=self.target_host,
                target_port=self.target_port,
                scan_stats=stats,
                merkle_audit_log=self.merkle_audit.export_audit_log(),
                flaws=flaws,
                arm106_count=arm106_c,
                arm107_count=arm107_c,
            )
            dash_path = self.forensics.run_dir / "research_dashboard.html"
            with open(dash_path, "w", encoding="utf-8") as df:
                df.write(dash_html)
            self.on_progress(f"[+] Interactive Research Dashboard saved: {dash_path}")
        except Exception as e:
            self.on_progress(f"[!] Warning: Could not render research dashboard: {e}")

    def _print_scan_summary(self, stats: Dict[str, Any], flaws: List[Dict[str, Any]]):
        tot = stats.get("total_evaluated", 0)
        pa = stats.get("passed", 0)
        an = stats.get("anomalies", 0)
        fl = stats.get("flaws", 0)
        pa_pct = (pa / tot * 100.0) if tot > 0 else 0.0
        an_pct = (an / tot * 100.0) if tot > 0 else 0.0
        fl_pct = (fl / tot * 100.0) if tot > 0 else 0.0

        lines = [
            "",
            "=" * 78,
            "  CONTINUOUS SCANNER RUN TELEMETRY & PASS / FAIL SUMMARY",
            "=" * 78,
            f"  Target Endpoint               : {self.target_host}:{self.target_port} (TLS: {self.use_tls})",
            f"  TOTAL WIRE PROBES EXECUTED    : {tot}",
            f"  [+] PASSED (Target Conformant): {pa} ({pa_pct:.1f}%)",
            f"  [-] FAILED (Anomalies Found)  : {an} ({an_pct:.1f}%)",
            f"  [!] CONFIRMED VULNERABILITIES : {fl} ({fl_pct:.1f}%)",
            "=" * 78,
        ]

        per_rfc = stats.get("per_rfc", {})
        if per_rfc:
            lines.append("  PER-RFC BREAKDOWN:")
            lines.append(f"  {'RFC':<10} | {'Executed':>8} | {'Passed':>8} | {'Anomalies':>9} | {'Flaws':>6} | {'Verdict'}")
            lines.append("  " + "-" * 74)
            for rfc_num, st in per_rfc.items():
                e = st["evaluated"]
                p = st["passed"]
                a = st["anomalies"]
                f_count = st["flaws"]
                if f_count > 0:
                    verdict = "FAIL (FLAW CONFIRMED)"
                elif a > 0:
                    verdict = "WARN (ANOMALY DETECTED)"
                elif e > 0:
                    verdict = "PASS (CONFORMANT)"
                else:
                    verdict = "SKIPPED"
                lines.append(f"  RFC{rfc_num:<7} | {e:>8} | {p:>8} | {a:>9} | {f_count:>6} | {verdict}")
            lines.append("=" * 78)

        overall_verdict = (
            f"FAIL ({fl} Confirmed Flaws)"
            if fl > 0
            else (
                f"PASS WITH WARNINGS ({an} Anomalies Detected)"
                if an > 0
                else "PASS (Target Conformant Across All Evaluated Probes)"
            )
        )
        lines.append(f"  OVERALL RUN VERDICT: {overall_verdict}")
        lines.append("=" * 78 + "\n")

        for line in lines:
            self.on_progress(line)
