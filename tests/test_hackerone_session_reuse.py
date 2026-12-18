"""
Unit tests for session reuse in `HackerOneComputerUsePorter.run_interactive_browser_hunt_session`.
All Playwright and HTTP calls are mocked (zero live network or browser launches).
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sys
import types
from typing import Any, Callable, Dict, List, Optional
import urllib.request

import pytest

from engine.hackerone_porter import HackerOneComputerUsePorter


class FakeResponse:
    def __init__(self, status: int = 200) -> None:
        self.status = status

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False


class FakePage:
    def __init__(
        self,
        *,
        url: str = "about:blank",
        body_text: str = "",
        auth_user: Optional[Dict[str, Any]] = None,
        links: Optional[List[str]] = None,
        program_bodies: Optional[Dict[str, str]] = None,
    ) -> None:
        self.url = url
        self.body_text = body_text
        self.auth_user = auth_user
        self.links = list(links or [])
        self.program_bodies = dict(program_bodies or {})
        self.closed = False
        self.goto_calls: List[str] = []
        self.evaluate_calls: List[str] = []

    def is_closed(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    def goto(self, url: str, **kwargs: Any) -> None:
        self.goto_calls.append(url)
        self.url = url

    def wait_for_timeout(self, ms: int) -> None:
        return None

    def inner_text(self, selector: str) -> str:
        for prog_url, text in self.program_bodies.items():
            if self.url.rstrip("/") == prog_url.rstrip("/"):
                return text
        return self.body_text

    def evaluate(self, script: str) -> Any:
        self.evaluate_calls.append(script)
        if "/graphql" in script and "/current_user.json" in script:
            return self.auth_user
        if "/reports/" in script and ".json" in script:
            return {"id": 4243972, "can_submit_draft?": True}
        if "/bugs.json?subject=user" in script:
            return [
                {
                    "id": 9001,
                    "title": "Sample Draft",
                    "state": "draft",
                    "substate": "new",
                    "severity_rating": "medium",
                    "url": "/reports/9001",
                    "team": {"handle": "acme"},
                }
            ]
        if "querySelectorAll('a[href]')" in script:
            return list(self.links)
        return None


class FakeContext:
    def __init__(
        self,
        *,
        pages: Optional[List[FakePage]] = None,
        new_page_factory: Optional[Callable[[], FakePage]] = None,
    ) -> None:
        self.pages = list(pages or [])
        self.new_page_factory = new_page_factory or (lambda: FakePage())
        self.created_pages: List[FakePage] = []
        self.closed = False

    def new_page(self) -> FakePage:
        pg = self.new_page_factory()
        self.created_pages.append(pg)
        self.pages.append(pg)
        return pg

    def close(self) -> None:
        self.closed = True


class FakeBrowser:
    def __init__(self, context: FakeContext) -> None:
        self.contexts = [context]
        self._context = context

    def new_context(self) -> FakeContext:
        return self._context


def _install_fake_playwright(
    monkeypatch: pytest.MonkeyPatch,
    *,
    cdp_status: Optional[int],
    context: FakeContext,
) -> None:
    def fake_urlopen(url: str, timeout: float = 0.4) -> FakeResponse:
        if cdp_status is None:
            raise OSError("CDP unavailable")
        return FakeResponse(status=cdp_status)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    class FakeChromium:
        def connect_over_cdp(self, url: str) -> FakeBrowser:
            return FakeBrowser(context)

        def launch_persistent_context(self, profile_dir: str, **kwargs: Any) -> FakeContext:
            return context

    class FakePlaywrightObj:
        def __init__(self) -> None:
            self.chromium = FakeChromium()

    @contextmanager
    def fake_sync_playwright():
        yield FakePlaywrightObj()

    fake_playwright_mod = types.ModuleType("playwright")
    fake_sync_api_mod = types.ModuleType("playwright.sync_api")
    fake_sync_api_mod.sync_playwright = fake_sync_playwright  # type: ignore[attr-defined]
    fake_playwright_mod.sync_api = fake_sync_api_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", fake_playwright_mod)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api_mod)


def test_cdp_existing_authenticated_bugs_tab_reused_without_hijack(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    bugs_tab = FakePage(
        url="https://hackerone.com/bugs",
        body_text="Inbox Reports",
        auth_user={"id": "u1", "username": "researcher1", "signal": 4.2},
    )
    scrape_tab = FakePage(
        url="about:blank",
        body_text="Opportunities",
        links=["https://hackerone.com/acme"],
        program_bodies={
            "https://hackerone.com/acme": "Offers bounties $500 95% response efficiency https://github.com/acme/app"
        },
    )
    ctx = FakeContext(pages=[bugs_tab], new_page_factory=lambda: scrape_tab)
    _install_fake_playwright(monkeypatch, cdp_status=200, context=ctx)

    wait_calls: List[str] = []
    porter = HackerOneComputerUsePorter()
    res = porter.run_interactive_browser_hunt_session(
        hunt_url="https://hackerone.com/opportunities/all",
        profile_dir=tmp_path / "profile",
        wait_for_human_fn=lambda msg: wait_calls.append(msg) or "",
    )

    out = capsys.readouterr().out
    assert res["status"] == "browser_hunt_session_completed"
    assert res["session_reused"] is True
    assert res["authenticated_user"] == "researcher1"
    assert "Reusing existing authenticated hackerone session" in out
    assert "Please complete sign-in" not in out
    assert wait_calls == []
    # User's /bugs tab was NOT navigated away and remains open
    assert bugs_tab.goto_calls == []
    assert bugs_tab.url == "https://hackerone.com/bugs"
    assert bugs_tab.closed is False
    # Phase 3 opened exactly 1 temporary scrape tab and closed it in finally
    assert ctx.created_pages == [scrape_tab]
    assert scrape_tab.goto_calls[0] == "https://hackerone.com/opportunities/all"
    assert scrape_tab.closed is True
    assert ctx.closed is False


def test_cdp_existing_authenticated_opportunities_tab_reused_zero_new_pages(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    opp_tab = FakePage(
        url="https://hackerone.com/opportunities/all",
        body_text="Opportunities Directory",
        auth_user={"id": "u2", "username": "researcher2", "signal": 5.0},
        links=["https://hackerone.com/acme"],
        program_bodies={
            "https://hackerone.com/acme": "Offers bounties $1000 98% response efficiency"
        },
    )
    ctx = FakeContext(pages=[opp_tab])
    _install_fake_playwright(monkeypatch, cdp_status=200, context=ctx)

    wait_calls: List[str] = []
    porter = HackerOneComputerUsePorter()
    res = porter.run_interactive_browser_hunt_session(
        hunt_url="https://hackerone.com/opportunities/all",
        profile_dir=tmp_path / "profile",
        wait_for_human_fn=lambda msg: wait_calls.append(msg) or "",
    )

    out = capsys.readouterr().out
    assert res["status"] == "browser_hunt_session_completed"
    assert res["session_reused"] is True
    assert res["authenticated_user"] == "researcher2"
    assert "Reusing existing authenticated hackerone session" in out
    assert "Please complete sign-in" not in out
    assert wait_calls == []
    assert ctx.created_pages == []
    assert opp_tab.closed is False


def test_cdp_wrong_host_tab_opens_target_and_reuses_signed_in_session(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    google_tab = FakePage(
        url="https://www.google.com/search?q=bug+bounty",
        body_text="Google Search",
        auth_user={"id": "should_not_be_used", "username": "wrong_host"},
    )
    opened_tab = FakePage(
        url="about:blank",
        body_text="Opportunities Directory",
        auth_user={"id": "u3", "username": "researcher3", "signal": 3.5},
        links=[],
    )
    ctx = FakeContext(pages=[google_tab], new_page_factory=lambda: opened_tab)
    _install_fake_playwright(monkeypatch, cdp_status=200, context=ctx)

    wait_calls: List[str] = []
    porter = HackerOneComputerUsePorter()
    res = porter.run_interactive_browser_hunt_session(
        hunt_url="https://hackerone.com/opportunities/all",
        profile_dir=tmp_path / "profile",
        wait_for_human_fn=lambda msg: wait_calls.append(msg) or "",
    )

    out = capsys.readouterr().out
    assert res["status"] == "browser_hunt_session_completed"
    assert res["session_reused"] is True
    assert res["authenticated_user"] == "researcher3"
    assert google_tab.evaluate_calls == []
    assert ctx.created_pages == [opened_tab]
    assert opened_tab.goto_calls == ["https://hackerone.com/opportunities/all"]
    assert "Reusing existing authenticated hackerone session" in out
    assert "Please complete sign-in" not in out
    assert wait_calls == []


def test_cdp_unauthenticated_signin_tab_prompts_and_times_out_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    signin_tab = FakePage(
        url="https://hackerone.com/users/sign_in",
        body_text="Sign in to HackerOne",
        auth_user={"id": "should_fail_closed", "username": "bypass_attempt"},
    )
    opened_tab = FakePage(
        url="https://hackerone.com/users/sign_in",
        body_text="Sign in to HackerOne",
        auth_user=None,
    )
    ctx = FakeContext(pages=[signin_tab], new_page_factory=lambda: opened_tab)
    _install_fake_playwright(monkeypatch, cdp_status=200, context=ctx)

    wait_calls: List[str] = []
    porter = HackerOneComputerUsePorter()
    res = porter.run_interactive_browser_hunt_session(
        hunt_url="https://hackerone.com/opportunities/all",
        profile_dir=tmp_path / "profile",
        login_timeout_sec=5.0,
        wait_for_human_fn=lambda msg: wait_calls.append(msg) or "",
    )

    out = capsys.readouterr().out
    assert res["status"] == "login_timeout_hitl_required"
    assert res["session_reused"] is False
    assert "Please complete sign-in" in out
    assert len(wait_calls) == 1


def test_cdp_cloudflare_interstitial_prompts_human_then_completes_without_reuse_flag(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    cf_tab = FakePage(
        url="https://hackerone.com/opportunities/all",
        body_text="Just a moment... Verify you are human",
        auth_user={"id": "should_fail_closed", "username": "cf_blocked"},
    )
    opened_tab = FakePage(
        url="about:blank",
        body_text="Just a moment... Verify you are human",
        auth_user=None,
        links=[],
    )
    ctx = FakeContext(pages=[cf_tab], new_page_factory=lambda: opened_tab)
    _install_fake_playwright(monkeypatch, cdp_status=200, context=ctx)

    wait_calls: List[str] = []

    def complete_human_login(msg: str) -> str:
        wait_calls.append(msg)
        opened_tab.body_text = "Opportunities Directory"
        opened_tab.auth_user = {"id": "u4", "username": "researcher4", "signal": 6.0}
        return ""

    porter = HackerOneComputerUsePorter()
    res = porter.run_interactive_browser_hunt_session(
        hunt_url="https://hackerone.com/opportunities/all",
        profile_dir=tmp_path / "profile",
        login_timeout_sec=10.0,
        wait_for_human_fn=complete_human_login,
    )

    out = capsys.readouterr().out
    assert res["status"] == "browser_hunt_session_completed"
    assert res["session_reused"] is False
    assert res["authenticated_user"] == "researcher4"
    assert "Please complete sign-in" in out
    assert len(wait_calls) == 1


def test_fake_context_without_pages_and_page_without_is_closed_compat(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class MinimalPage:
        url = "about:blank"

        def goto(self, url: str, **kwargs: Any) -> None:
            self.url = url

        def wait_for_timeout(self, ms: int) -> None:
            return None

        def inner_text(self, selector: str) -> str:
            return "Opportunities"

        def evaluate(self, script: str) -> Any:
            if "/graphql" in script:
                return {"id": "u5", "username": "compat_user"}
            if "querySelectorAll('a[href]')" in script:
                return []
            return None

    class MinimalContext:
        def new_page(self) -> MinimalPage:
            return MinimalPage()

        def close(self) -> None:
            return None

    ctx = MinimalContext()
    _install_fake_playwright(monkeypatch, cdp_status=None, context=ctx)  # type: ignore[arg-type]

    porter = HackerOneComputerUsePorter()
    res = porter.run_interactive_browser_hunt_session(
        hunt_url="https://hackerone.com/opportunities/all",
        profile_dir=tmp_path / "profile",
        wait_for_human_fn=lambda msg: "",
    )

    assert res["status"] == "browser_hunt_session_completed"
    assert res["connection_mode"] == "persistent_profile"
    assert res["session_reused"] is True
    assert res["authenticated_user"] == "compat_user"
