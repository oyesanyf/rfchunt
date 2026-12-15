"""
Strands-Compatible Read-Only HackerOne Hacker API v1 Tool (`engine/strands_hackerone_tool.py`)
=============================================================================================

Exposes all 19 read-only HackerOne Hacker API v1 intelligence, scope, triage,
payment, and unsubmitted draft-inspection actions via a unified `hackerone(...)`
interface, strictly enforcing Draft-Only HITL invariants:

  - Live report submission and report commenting (`submit`, `submit_report`,
    `submit_approved_draft`, `create_report`, `create_comment`, `post_comment`)
    are unconditionally blocked with `PermissionError`.
  - Every response explicitly records `submission_allowed=False` and
    `draft_only_hitl_enforced=True`.
  - Lazily attaches `@strands.tool` when `strands` is installed without
    introducing a hard dependency on `strands-agents` or `boto3`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple, TypeVar, Union

from engine.hackerone_porter import HackerOneApiClient

_F = TypeVar("_F", bound=Callable[..., Any])

try:
    from strands import tool as _strands_tool  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - optional runtime dependency
    def _strands_tool(fn: _F) -> _F:
        return fn


SUPPORTED_ACTIONS: Tuple[str, ...] = (
    "programs",
    "program_info",
    "program_scope",
    "program_weaknesses",
    "hacktivity",
    "my_reports",
    "report_details",
    "balance",
    "earnings",
    "payouts",
    "profile",
    "invitations",
    "notifications",
    "needs_action_reports",
    "scope_exclusions",
    "policy_versions",
    "program_updates",
    "custom_fields",
    "report_intents",
)

_FORBIDDEN_WRITE_ACTIONS: frozenset[str] = frozenset(
    {
        "submit",
        "submit_report",
        "submit_approved_draft",
        "create_report",
        "create_comment",
        "post_comment",
    }
)


def _require_handle(action: str, program_handle: str) -> str:
    handle = str(program_handle or "").strip()
    if not handle:
        raise ValueError(f"program_handle is required for HackerOne action {action!r}.")
    return handle


def _require_report_id(action: str, report_id: str) -> str:
    rid = str(report_id or "").strip()
    if not rid:
        raise ValueError(f"report_id is required for HackerOne action {action!r}.")
    return rid


@_strands_tool
def hackerone(
    action: str,
    program_handle: str = "",
    query: str = "",
    report_id: str = "",
    page: int = 1,
    limit: int = 25,
    state: str = "open",
    invite_type: str = "",
    unread_only: bool = True,
    sort: str = "-disclosed_at",
    created_after: str = "",
    workspace_root: Optional[Union[str, Path]] = None,
    client: Optional[HackerOneApiClient] = None,
) -> Dict[str, Any]:
    """
    Read-only HackerOne Hacker API v1 tool across 19 intelligence, scope,
    earnings, notification, and draft-intent inspection actions.
    """
    norm_action = str(action or "").strip().lower()
    if norm_action in _FORBIDDEN_WRITE_ACTIONS:
        raise PermissionError(
            f"Draft-Only HITL Law: action {norm_action!r} is unconditionally forbidden "
            "(submission_allowed=False, draft_only_hitl_enforced=True)."
        )
    if norm_action not in SUPPORTED_ACTIONS:
        raise ValueError(
            f"Unsupported HackerOne action {action!r}; choose from {SUPPORTED_ACTIONS}"
        )

    ws_root = Path(workspace_root) if workspace_root is not None else None
    cli = client or HackerOneApiClient(workspace_root=ws_root)
    eff_limit = max(1, min(100, int(limit or 25)))
    eff_page = max(1, int(page or 1))

    result_data: Any
    if norm_action == "programs":
        campaigns = cli.list_campaigns(query=str(query or ""), limit=eff_limit)
        result_data = [c.to_dict() for c in campaigns]
    elif norm_action == "program_info":
        result_data = cli.get_program_info(_require_handle(norm_action, program_handle))
    elif norm_action == "program_scope":
        handle = _require_handle(norm_action, program_handle)
        camp = cli.fetch_campaign_scope(handle)
        result_data = {
            **camp.to_dict(),
            "structured_scopes": list(cli._structured_scope_cache.get(camp.handle, [])),
        }
    elif norm_action == "program_weaknesses":
        result_data = cli.list_program_weaknesses(_require_handle(norm_action, program_handle))
    elif norm_action == "hacktivity":
        result_data = cli.search_hacktivity(
            query=str(query or ""),
            sort=str(sort or "-disclosed_at"),
            page=eff_page,
            limit=eff_limit,
        )
    elif norm_action == "my_reports":
        result_data = cli.list_my_reports(limit=eff_limit)
    elif norm_action == "report_details":
        result_data = cli.get_report_details(_require_report_id(norm_action, report_id))
    elif norm_action == "balance":
        result_data = cli.get_balance()
    elif norm_action == "earnings":
        result_data = cli.list_earnings(page=eff_page, limit=eff_limit)
    elif norm_action == "payouts":
        result_data = cli.list_payouts(page=eff_page, limit=eff_limit)
    elif norm_action == "profile":
        result_data = cli.get_my_profile()
    elif norm_action == "invitations":
        result_data = cli.list_open_invitations(
            state=str(state or "open"),
            invite_type=(str(invite_type).strip() or None) if invite_type else None,
            limit=eff_limit,
        )
    elif norm_action == "notifications":
        result_data = cli.list_notifications(
            unread_only=bool(unread_only),
            created_after=(str(created_after).strip() or None) if created_after else None,
            limit=eff_limit,
        )
    elif norm_action == "needs_action_reports":
        result_data = cli.list_needs_action_reports(limit=eff_limit)
    elif norm_action == "scope_exclusions":
        result_data = cli.list_program_scope_exclusions(_require_handle(norm_action, program_handle))
    elif norm_action == "policy_versions":
        result_data = cli.list_program_policy_versions(
            _require_handle(norm_action, program_handle),
            limit=eff_limit,
        )
    elif norm_action == "program_updates":
        result_data = cli.list_program_updates(
            _require_handle(norm_action, program_handle),
            limit=eff_limit,
        )
    elif norm_action == "custom_fields":
        result_data = cli.list_program_custom_fields(_require_handle(norm_action, program_handle))
    else:  # report_intents
        result_data = cli.list_report_intents(limit=eff_limit)

    count = len(result_data) if isinstance(result_data, (list, dict)) else 0
    return {
        "status": "ok",
        "action": norm_action,
        "count": count,
        "data": result_data,
        "submission_allowed": False,
        "draft_only_hitl_enforced": True,
    }


__all__ = ["SUPPORTED_ACTIONS", "hackerone"]
