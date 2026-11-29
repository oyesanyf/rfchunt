"""
Tests for 100% Standalone, Antigravity-Free RFCHunt CLI Execution
(`tests/test_standalone_cli.py`)
=================================================================

Verifies:
1. Standalone read-only HackerOne email RL transports:
   - Offline `.mbox` archive ingestion (`RFCHUNT_OFFLINE=1`)
   - Offline `.eml` directory ingestion (`RFCHUNT_OFFLINE=1`)
   - Standalone IMAP4_SSL (`select(..., readonly=True)` + `BODY.PEEK[]`)
   - Standalone Google Gmail REST API v1 (`GET` only + OAuth2 refresh-token renewal)
   - Hard exclusion of Antigravity `gmail` plugin CLI in `--standalone` / `RFCHUNT_STANDALONE=1`
2. Zero-PATH cross-platform executable resolution (`resolve_python_script_executable`)
3. Antigravity `~/.gemini/*` home-skill exclusion in `PreflightDiscoveryEngine`
4. Universal 56/56 direct in-process MCP-to-CLI tool parity (`--list-tools` / `--call-tool`)
   with `_reject_shell_execution` preserved
5. 10-pillar `StandaloneCliDoctor` diagnostics
6. Live end-to-end subprocess execution through `rfchunt.cmd` / `rfchunt.ps1` with
   `RFCHUNT_STANDALONE=1` and `RFCHUNT_OFFLINE=1`
"""

from __future__ import annotations

import base64
from email.message import EmailMessage
import io
import json
import mailbox
import os
from pathlib import Path
import subprocess
import sys
from unittest import mock

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_rfc5322_email(
    *,
    sender: str,
    subject: str,
    body: str,
    message_id: str,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "researcher@example.org"
    msg["Subject"] = subject
    msg["Date"] = "Sun, 29 Nov 2026 12:00:00 +0000"
    msg["Message-ID"] = message_id
    msg.set_content(body)
    return msg


def test_standalone_local_mbox_and_eml_offline_ingestion_with_nda_airlock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from engine.gmail_h1_rl_ingester import GmailHackerOneRLFeedbackEngine
    from engine.openpipe_art_bridge import OpenPipeArtBridge

    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("RFCHUNT_STANDALONE", "1")

    # 1. Build a real .mbox archive with 1 personal email (must be ignored) + 2 HackerOne emails
    mbox_path = tmp_path / "hackerone_takeout.mbox"
    mb = mailbox.mbox(str(mbox_path))
    try:
        mb.add(
            _build_rfc5322_email(
                sender="colleague@private.org",
                subject="Private note #999999",
                body="Confidential personal conversation.",
                message_id="<personal-1@private.org>",
            )
        )
        mb.add(
            _build_rfc5322_email(
                sender="HackerOne <no-reply@hackerone.com>",
                subject="[Ruby] Report #4246037 closed as Duplicate",
                body=(
                    "Closed as duplicate of public upstream issue ruby/net-http#378. "
                    "Real proxies (nginx / HAProxy) already reject the malformed response bytes. "
                    "Contact secret_person@private.org."
                ),
                message_id="<h1-4246037@hackerone.com>",
            )
        )
        mb.add(
            _build_rfc5322_email(
                sender="HackerOne <no-reply@hackerone.com>",
                subject="[Common Codes] You were awarded a $2,000 bounty on report #5123456",
                body="Congratulations! Common Codes awarded a $2,000 bounty on https://hackerone.com/reports/5123456.",
                message_id="<h1-5123456@hackerone.com>",
            )
        )
        mb.flush()
    finally:
        mb.close()

    eng = GmailHackerOneRLFeedbackEngine(reports_dir=tmp_path / "reports_mbox")
    res = eng.sync_and_export(mail_path=mbox_path, offline=True, standalone=True)
    assert res["status"] == "completed"
    assert res["source_mode"] == "local_archive_readonly"
    assert res["events_parsed"] == 2
    assert res["new_events_ingested"] == 2
    assert res["total_bounty_usd"] == 2000.0
    assert res["failure_tag_counts"]["proxy_rejects_malformed_response"] >= 1
    assert res["failure_tag_counts"]["public_upstream_github_issue_duplicate"] >= 1

    art_txt = Path(res["art_jsonl_path"]).read_text(encoding="utf-8")
    assert "secret_person@private.org" not in art_txt
    assert "Common Codes" not in art_txt
    assert "Confidential personal conversation" not in art_txt
    assert '"nda_local_only": true' in art_txt
    assert '"contains_raw_email_text": false' in art_txt

    # Hard NDA Airlock still blocks any cloud/remote RL server upload
    with pytest.raises(PermissionError):
        OpenPipeArtBridge().run_training(
            res["art_jsonl_path"],
            remote_backend_url="https://art.example.test",
            offline=True,
            resources_override={"total_ram_gb": 8.0, "free_ram_gb": 2.0, "free_vram_gb": 0.0, "cpu_count": 4, "free_disk_gb": 20.0},
        )

    # 2. Build a directory of .eml files and ingest 100% offline
    eml_dir = tmp_path / "emls"
    eml_dir.mkdir()
    eml_msg = _build_rfc5322_email(
        sender="HackerOne <no-reply@hackerone.com>",
        subject="[Oppo] Report #4244055 closed as Informative",
        body="Source code analysis only without on-device reproduction on actual hardware (dmesg/kasan).",
        message_id="<h1-4244055@hackerone.com>",
    )
    (eml_dir / "oppo.eml").write_bytes(eml_msg.as_bytes())

    eng2 = GmailHackerOneRLFeedbackEngine(reports_dir=tmp_path / "reports_eml")
    res_eml = eng2.sync_and_export(mail_path=eml_dir, mail_source="eml", offline=True, standalone=True)
    assert res_eml["status"] == "completed"
    assert res_eml["events_parsed"] == 1
    assert res_eml["failure_tag_counts"]["hardware_evidence_missing"] == 1


def test_standalone_imap_readonly_and_gmail_rest_api_and_cli_block(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from engine.gmail_h1_rl_ingester import (
        GmailHackerOneRLFeedbackEngine,
        fetch_hackerone_emails_via_gmail_api,
        fetch_hackerone_emails_via_imap,
    )

    # 1. Verify IMAP backend enforces protocol-level readonly=True (EXAMINE) and BODY.PEEK[]
    sample_raw = _build_rfc5322_email(
        sender="HackerOne <no-reply@hackerone.com>",
        subject="[Ruby] Report #4246031 closed as Informative",
        body="URI.parse is not designed to validate RFC 3986 strictly. Please open an issue or a pull request.",
        message_id="<imap-4246031@hackerone.com>",
    ).as_bytes()

    imap_calls: dict = {"select": None, "fetch": None, "logged_out": False}

    class _FakeIMAP:
        def __init__(self, host, port, ssl_context=None, timeout=None):
            imap_calls["host"] = host
            imap_calls["port"] = port

        def login(self, user, pw):
            imap_calls["user"] = user
            return "OK", [b"Logged in"]

        def select(self, mailbox="INBOX", readonly=False):
            imap_calls["select"] = (mailbox, readonly)
            return "OK", [b"1"]

        def search(self, charset, *criteria):
            imap_calls["search"] = criteria
            return "OK", [b"42"]

        def fetch(self, msg_id, spec):
            imap_calls["fetch"] = (msg_id, spec)
            return "OK", [(b"42 (BODY[] {200})", sample_raw), b")"]

        def logout(self):
            imap_calls["logged_out"] = True
            return "BYE", [b"bye"]

    with mock.patch("engine.gmail_h1_rl_ingester.imaplib.IMAP4_SSL", _FakeIMAP):
        msgs, err = fetch_hackerone_emails_via_imap(
            host="imap.gmail.com",
            port=993,
            username="tester@example.org",
            password="app-password-placeholder",
            max_messages=10,
        )
    assert err is None
    assert len(msgs) == 1
    assert imap_calls["select"] == ("INBOX", True)  # Strictly read-only EXAMINE
    assert imap_calls["fetch"] == (b"42", "(BODY.PEEK[])")  # Never marks message as \Seen
    assert imap_calls["logged_out"] is True

    # 2. Verify standalone Gmail REST API v1 uses OAuth2 refresh + strictly GET messages
    seen_urls: list[str] = []

    class _FakeResp:
        def __init__(self, payload: dict):
            self._b = json.dumps(payload).encode("utf-8")

        def read(self):
            return self._b

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _fake_urlopen(req, timeout=None):
        url = req.full_url
        seen_urls.append(f"{req.get_method()} {url}")
        if "oauth2.googleapis.com/token" in url:
            return _FakeResp({"access_token": "fresh_readonly_token"})
        if "/messages?" in url:
            return _FakeResp({"messages": [{"id": "msg_abc123"}]})
        if "/messages/msg_abc123" in url:
            b64 = base64.urlsafe_b64encode(b"Report #555111 Triaged by program.").decode("ascii").rstrip("=")
            return _FakeResp(
                {
                    "id": "msg_abc123",
                    "threadId": "th_1",
                    "internalDate": "1764400000000",
                    "payload": {
                        "headers": [
                            {"name": "From", "value": "HackerOne <no-reply@hackerone.com>"},
                            {"name": "Subject", "value": "[Acme] Report #555111 Triaged"},
                        ],
                        "parts": [{"mimeType": "text/plain", "body": {"data": b64}}],
                    },
                }
            )
        raise AssertionError(f"Unexpected URL: {url}")

    tok_file = tmp_path / "gmail_readonly_token.json"
    tok_file.write_text(
        json.dumps(
            {
                "client_id": "cid",
                "client_secret": "csec",
                "refresh_token": "rtok",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        ),
        encoding="utf-8",
    )
    with mock.patch("engine.gmail_h1_rl_ingester.urllib.request.urlopen", side_effect=_fake_urlopen):
        api_msgs, api_err = fetch_hackerone_emails_via_gmail_api(token_file=tok_file, max_messages=5)
    assert api_err is None
    assert len(api_msgs) == 1
    assert any(u.startswith("POST https://oauth2.googleapis.com/token") for u in seen_urls)
    assert any(u.startswith("GET https://gmail.googleapis.com/gmail/v1/users/me/messages?") for u in seen_urls)
    assert all("/send" not in u and "/trash" not in u and "/modify" not in u for u in seen_urls)

    # 3. Verify Antigravity `gmail_cli` transport is explicitly blocked in `--standalone` mode
    monkeypatch.setenv("RFCHUNT_STANDALONE", "1")
    eng = GmailHackerOneRLFeedbackEngine(reports_dir=tmp_path / "reports_blocked")
    blocked = eng.sync_and_export(mail_source="gmail_cli", offline=False, standalone=True)
    assert blocked["status"] == "error"
    assert blocked["source_mode"] == "gmail_cli_blocked_standalone"


def test_zero_path_executable_resolver_preflight_isolation_and_direct_tool_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from engine.preflight_discovery import LocalSkillDiscoveryAndSafetyGate
    from engine.standalone_runtime import (
        StandaloneCliDoctor,
        invoke_tool_standalone,
        list_standalone_tools,
        resolve_python_script_executable,
    )

    # 1. Even with empty PATH, resolve_python_script_executable finds tools in sys.executable's Scripts/bin
    monkeypatch.setenv("PATH", "")
    uv_or_pytest = resolve_python_script_executable("pytest")
    assert uv_or_pytest is not None and uv_or_pytest.is_file()

    # 2. Standalone mode cleanly excludes ~/.gemini/* in LocalSkillDiscoveryAndSafetyGate
    monkeypatch.setenv("RFCHUNT_STANDALONE", "1")
    fake_home = tmp_path / "home"
    gemini_skill = fake_home / ".gemini" / "antigravity" / "builtin" / "skills" / "demo_agy_skill"
    gemini_skill.mkdir(parents=True)
    (gemini_skill / "SKILL.md").write_text("---\nname: demo_agy_skill\ndescription: http security\n---\n", encoding="utf-8")
    with mock.patch("pathlib.Path.home", return_value=fake_home):
        res_skills = LocalSkillDiscoveryAndSafetyGate().discover_and_load(
            workspace_root=tmp_path,
            active_categories=["web_api"],
            active_languages=["python"],
            include_home_skills=True,
            include_rfchunt_registries=False,
        )
    loaded_names = [s.get("name") for s in (res_skills.get("loaded_skills") or [])]
    assert "demo_agy_skill" not in loaded_names

    # 3. Universal 56/56 MCP-to-CLI direct in-process tool parity (zero MCP daemon / zero Antigravity)
    tools = list_standalone_tools(db_path=str(tmp_path / "test_tools.db"))
    assert len(tools) >= 56
    tool_names = {t["name"] for t in tools}
    assert {"art_rl_status", "android_studio_status", "run_formal_verification", "run_mathematical_proof_oracle"}.issubset(
        tool_names
    )

    direct_res = invoke_tool_standalone(
        "art_rl_status",
        {"probe_endpoints": False},
        db_path=str(tmp_path / "test_tools.db"),
    )
    assert direct_res["status"] == "completed"
    assert direct_res["antigravity_required"] is False
    assert "standalone_email_backends" in direct_res["result"]

    # Shell execution guard MUST remain enforced in direct standalone invocation too
    rejected = invoke_tool_standalone(
        "art_rl_status",
        {"shell": True, "command": "whoami"},
        db_path=str(tmp_path / "test_tools.db"),
    )
    assert rejected["status"] == "error"

    # 4. StandaloneCliDoctor verifies all 10 pillars
    diag = StandaloneCliDoctor.run_diagnostics(probe_endpoints=False, db_path=str(tmp_path / "test_tools.db"))
    assert diag["antigravity_required"] is False
    assert diag["standalone_mode_active"] is True
    assert all(diag["cli_launchers"].values())
    assert diag["toolchains"]["lean4_module_count"] >= 8
    assert diag["mcp_to_cli_parity"]["total_tools_accessible_via_cli"] >= 56


def test_real_subprocess_standalone_cli_launcher_end_to_end(tmp_path: Path) -> None:
    """Executes the real zero-PATH standalone CLI wrapper in a clean Antigravity-free subprocess."""
    env = os.environ.copy()
    env["RFCHUNT_STANDALONE"] = "1"
    env["RFCHUNT_OFFLINE"] = "1"
    env["RFCHUNT_PYTHON"] = sys.executable
    # Strip any Antigravity env vars to prove 100% independence
    for k in list(env.keys()):
        if k.startswith("AGY_") or "ANTIGRAVITY" in k.upper():
            env.pop(k, None)

    launcher = [str(REPO_ROOT / "rfchunt.cmd")] if os.name == "nt" else ["bash", str(REPO_ROOT / "rfchunt")]
    cf = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0

    proc = subprocess.run(
        [*launcher, "--standalone", "--standalone-doctor", "--json", "--db", str(tmp_path / "doc.db")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        cwd=str(REPO_ROOT),
        timeout=60,
        shell=False,
        creationflags=cf,
        check=False,
    )
    assert proc.returncode == 0, f"Launcher failed: {proc.stderr}\n{proc.stdout}"
    data = json.loads(proc.stdout)
    assert data["antigravity_required"] is False
    assert data["standalone_mode_active"] is True
    assert data["mcp_to_cli_parity"]["total_tools_accessible_via_cli"] >= 56

    # Verify first-class standalone CLI shortcuts (--list-tools, --android-studio-status, --proof-oracle)
    for extra_args, check_fn in [
        (["--list-tools", "--json"], lambda d: d.get("count", 0) >= 56 and d.get("antigravity_required") is False),
        (["--android-studio-status"], lambda d: d.get("status") == "completed" and d.get("antigravity_required") is False),
        (
            ["--proof-oracle"],
            lambda d: d.get("status") == "completed"
            and d.get("antigravity_required") is False
            and isinstance((d.get("result") or {}).get("result"), dict)
            and (d["result"]["result"].get("oracle_kind") == "dolev_yao"),
        ),
    ]:
        p_sub = subprocess.run(
            [*launcher, "--standalone", *extra_args, "--db", str(tmp_path / "doc.db")],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            cwd=str(REPO_ROOT),
            timeout=60,
            shell=False,
            creationflags=cf,
            check=False,
        )
        assert p_sub.returncode == 0, f"Launcher {extra_args} failed: {p_sub.stderr}\n{p_sub.stdout}"
        parsed = json.loads(p_sub.stdout)
        assert check_fn(parsed), f"Unexpected output for {extra_args}: {parsed}"
