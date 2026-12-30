from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from engine.bounty_money_engine import BountyMoneyEngine


def test_speculative_poe1_lead_filtered_before_lean4_gate(tmp_path: Path) -> None:
    engine = BountyMoneyEngine(reports_dir=tmp_path / "reports")
    candidates = [
        {
            "report_id": "LEAD-1",
            "program": "anthropic",
            "title": "LEAD [POE=1]: Attack Path to Sink: [ZERO_DAY_CANDIDATE] Zero-Day",
            "severity": "high",
            "poe_level": 1,
            "evidence_type": "static_only",
        }
    ]
    with patch("engine.bounty_money_engine.verify_draft_quality_with_lean4") as mock_lean4:
        res = engine.process_candidates_save_and_push(candidates, dry_run=True, enforce_lean4_gate=True)
    mock_lean4.assert_not_called()
    assert any(
        r.get("status") == "noise_filtered_speculative_poe1"
        for r in (res.get("gate_records") or [])
    )
