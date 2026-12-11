"""Precision regression tests for SEM-PROXY-SECRET-LEAK-009 & SEM-CLOUD-IAM-WILDCARD-018."""

from __future__ import annotations

from pathlib import Path

from engine.semantic_boundary_detectors import scan_repository_semantic_boundaries


def test_proxy_secret_leak_skips_imports_consts_and_enums(tmp_path: Path) -> None:
    (tmp_path / "aws-sigv4.ts").write_text(
        """
/**
 * SigV4 protocol helper.
 */
export const SIGV4_ALGORITHM = 'AWS4-HMAC-SHA256';
import { createSigv4Planner } from './credential-aws-pairs.js';
const sigv4PolicySchema = z.enum(['deny', 'passthrough']);
export function respondDenied(reason: string): void {
  // policy decision for SigV4 shapes that cannot be re-signed
  console.log(reason);
}
""",
        encoding="utf-8",
    )
    res = scan_repository_semantic_boundaries(tmp_path, scan_profile="hackerone")
    rule_ids = [f["rule_id"] for f in res["findings"]]
    assert "SEM-PROXY-SECRET-LEAK-009" not in rule_ids


def test_proxy_secret_leak_still_flags_real_header_injection(tmp_path: Path) -> None:
    (tmp_path / "proxy.ts").write_text(
        """
export function forward(headers: Record<string, string>, secret_key: string): void {
  headers['authorization'] = `Bearer ${secret_key}`;
}
""",
        encoding="utf-8",
    )
    res = scan_repository_semantic_boundaries(tmp_path, scan_profile="hackerone")
    rule_ids = [f["rule_id"] for f in res["findings"]]
    assert "SEM-PROXY-SECRET-LEAK-009" in rule_ids


def test_cloud_iam_skips_comments_and_docstrings_for_imds(tmp_path: Path) -> None:
    (tmp_path / "sandbox-config.ts").write_text(
        """
/** IP literal or CIDR range (`10.0.0.0/8`, `169.254.169.254`). */
export const example = true;
// Without this, 2852039166 (= 169.254.169.254) slips past a denylist.
export function canonicalize(host: string): string {
  return host;
}
""",
        encoding="utf-8",
    )
    res = scan_repository_semantic_boundaries(tmp_path, scan_profile="hackerone")
    rule_ids = [f["rule_id"] for f in res["findings"]]
    assert "SEM-CLOUD-IAM-WILDCARD-018" not in rule_ids


def test_cloud_iam_still_flags_real_unpinned_imds_url(tmp_path: Path) -> None:
    (tmp_path / "meta.ts").write_text(
        """
export async function fetchCreds(): Promise<Response> {
  return fetch('http://169.254.169.254/latest/meta-data/iam/security-credentials/');
}
""",
        encoding="utf-8",
    )
    res = scan_repository_semantic_boundaries(tmp_path, scan_profile="hackerone")
    rule_ids = [f["rule_id"] for f in res["findings"]]
    assert "SEM-CLOUD-IAM-WILDCARD-018" in rule_ids
