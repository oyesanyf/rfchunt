"""
RFCHunt Fail-Closed HTTPS Git Repository Cloner (`--clone`)
===========================================================
Provides safe, shallow (`--depth 1`), process-isolated (`shell=False`, `CREATE_NO_WINDOW`)
repository cloning for `--clone [URL_OR_SLUG]` across `--all`, `--ensemble`, `--hackerone`,
`--hunt`, `hunt.py`, and `scripts/autonomous_hunt.py`.

Security Guardrails (Fail-Closed):
  - Strictly allows ONLY `https://` repositories on `github.com`, `gitlab.com`, or
    `bitbucket.org`, or canonical `owner/repo` slugs (normalized to `https://github.com/owner/repo.git`).
  - Rejects `file://`, `ssh://`, `http://`, `ext::`, embedded credentials, path traversal (`..`),
    control characters, and leading-dash git option injection (`-u...`, `--upload-pack=...`).
  - Uses `GIT_TERMINAL_PROMPT=0` and `stdin=subprocess.DEVNULL` so headless runs never hang.
  - Respects `--dry-run` (zero network/filesystem mutations) and `RFCHUNT_OFFLINE=1` (uses
    existing local cache mirror when present).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, Optional, Sequence
import urllib.parse

AUTO_UNLOCKED_SENTINEL = "__AUTO_UNLOCKED__"

ALLOWED_CLONE_HOSTS = frozenset({"github.com", "gitlab.com", "bitbucket.org"})
_SLUG_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
_PROG_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


@dataclass(frozen=True)
class CloneSpec:
    """Validated HTTPS repository clone target."""

    program_handle: str
    host: str
    owner: str
    repo: str
    slug: str
    https_url: str
    cache_dir_name: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CloneResult:
    """Outcome of a shallow clone/update operation."""

    status: str  # cloned | updated | cached_offline | dry_run_planned | failed
    spec: CloneSpec
    local_path: str
    dry_run: bool = False
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["spec"] = self.spec.to_dict()
        return d


def parse_clone_spec(raw: str, *, default_program: str = "generic") -> CloneSpec:
    """
    Validates and normalizes a `--clone` target into a fail-closed `CloneSpec`.

    Accepted forms:
      - `https://github.com/owner/repo` (or `.git`, trailing `/`, or gitlab.com / bitbucket.org)
      - `owner/repo` (normalized to `https://github.com/owner/repo.git`)
      - `program_handle=https://github.com/owner/repo` or `program_handle=owner/repo`
    """
    text = str(raw or "").strip()
    if not text:
        raise ValueError("Empty --clone target.")
    if any(ch in text for ch in ("\r", "\n", "\x00", "\t")) or " " in text:
        raise PermissionError(f"Refusing unsafe --clone target with whitespace/control characters: {raw!r}")

    prog = (default_program or "generic").strip().lower() or "generic"
    target_part = text
    if "=" in text and not text.lower().startswith("https://"):
        left, right = text.split("=", 1)
        left_clean = left.strip().lower()
        if not _PROG_HANDLE_RE.match(left_clean):
            raise PermissionError(f"Invalid program prefix in --clone spec: {left!r}")
        prog = left_clean
        target_part = right.strip()

    if not target_part or target_part.startswith("-"):
        raise PermissionError(f"Refusing unsafe --clone target starting with '-': {raw!r}")
    if ".." in target_part or "\\" in target_part:
        raise PermissionError(f"Refusing path traversal in --clone target: {raw!r}")
    low = target_part.lower()
    if low.startswith(("file:", "ssh:", "git@", "git:", "http:", "ext:", "ftp:")):
        raise PermissionError(f"Refusing non-HTTPS --clone protocol: {raw!r}")

    if "://" in target_part:
        parsed = urllib.parse.urlparse(target_part)
        if parsed.scheme != "https":
            raise PermissionError(f"Only HTTPS git URLs are permitted for --clone: {raw!r}")
        if parsed.username or parsed.password:
            raise PermissionError(f"Refusing embedded credentials in --clone URL: {raw!r}")
        host = (parsed.hostname or "").lower()
        if host not in ALLOWED_CLONE_HOSTS:
            raise PermissionError(
                f"Host {host!r} not in allowed --clone hosts ({sorted(ALLOWED_CLONE_HOSTS)})."
            )
        if parsed.query or parsed.fragment:
            raise PermissionError(f"Refusing query/fragment in --clone URL: {raw!r}")
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) != 2:
            raise ValueError(f"Expected https://<host>/<owner>/<repo> in --clone URL, got: {raw!r}")
        owner, repo_raw = parts[0], parts[1]
    else:
        host = "github.com"
        parts = [p for p in target_part.strip("/").split("/") if p]
        if len(parts) != 2:
            raise ValueError(f"Expected <owner>/<repo> or HTTPS URL for --clone, got: {raw!r}")
        owner, repo_raw = parts[0], parts[1]

    repo = repo_raw[:-4] if repo_raw.lower().endswith(".git") else repo_raw
    if not _SLUG_SEGMENT_RE.match(owner) or not _SLUG_SEGMENT_RE.match(repo):
        raise PermissionError(f"Invalid owner/repo characters in --clone target: {raw!r}")
    if owner in (".", "..") or repo in (".", ".."):
        raise PermissionError(f"Invalid owner/repo segment in --clone target: {raw!r}")

    slug = f"{owner}/{repo}"
    https_url = f"https://{host}/{owner}/{repo}.git"
    cache_name = f"{owner}__{repo}" if host == "github.com" else f"{host}__{owner}__{repo}"
    cache_name = re.sub(r"[^A-Za-z0-9._-]+", "_", cache_name)

    return CloneSpec(
        program_handle=prog,
        host=host,
        owner=owner,
        repo=repo,
        slug=slug,
        https_url=https_url,
        cache_dir_name=cache_name,
    )


def _git_subprocess_env() -> Dict[str, str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = ""
    return env


def _git_longpath_args() -> list[str]:
    """Returns Windows-safe git config flags preventing 260-char MAX_PATH clone failures."""
    return ["-c", "core.longpaths=true"] if os.name == "nt" else []


def clone_or_update_repo(
    spec_or_raw: CloneSpec | str,
    cache_root: str | Path,
    *,
    default_program: str = "generic",
    dry_run: bool = False,
    offline: Optional[bool] = None,
    timeout_sec: float = 120.0,
    clone_url_override: Optional[str] = None,
) -> CloneResult:
    """
    Shallow-clones (`--depth 1`) or updates a validated `CloneSpec` inside `cache_root`.

    - Always executes `git` with `shell=False`, `CREATE_NO_WINDOW`, `stdin=subprocess.DEVNULL`,
      `-c core.longpaths=true` on Windows, and `--` argument termination.
    - When `dry_run=True`, performs zero network or filesystem writes.
    - When `offline=True` (or `RFCHUNT_OFFLINE=1`), returns an existing local cache clone if
      available or fails closed cleanly without attempting network I/O.
    """
    spec = spec_or_raw if isinstance(spec_or_raw, CloneSpec) else parse_clone_spec(spec_or_raw, default_program=default_program)
    root = Path(cache_root).resolve()
    dest = (root / spec.cache_dir_name).resolve()
    if dest.parent != root:
        raise PermissionError(f"Refusing clone destination outside cache root: {dest}")

    if dry_run:
        return CloneResult(
            status="dry_run_planned",
            spec=spec,
            local_path=str(dest),
            dry_run=True,
        )

    eff_offline = (
        bool(offline)
        if offline is not None
        else str(os.environ.get("RFCHUNT_OFFLINE", "")).strip().lower() in ("1", "true", "yes")
    )
    if eff_offline and clone_url_override is None:
        if (dest / ".git").exists():
            return CloneResult(status="cached_offline", spec=spec, local_path=str(dest))
        return CloneResult(
            status="failed",
            spec=spec,
            local_path=str(dest),
            error="RFCHUNT_OFFLINE=1 prevents cloning uncached remote repository.",
        )

    root.mkdir(parents=True, exist_ok=True)
    win_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
    env = _git_subprocess_env()
    lp_args = _git_longpath_args()
    effective_url = str(clone_url_override) if clone_url_override is not None else spec.https_url

    try:
        if (dest / ".git").exists():
            p_fetch = subprocess.run(
                ["git", *lp_args, "-C", str(dest), "fetch", "--depth", "1", "origin"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                check=False,
                env=env,
                creationflags=win_flags,
            )
            if p_fetch.returncode != 0:
                return CloneResult(
                    status="failed",
                    spec=spec,
                    local_path=str(dest),
                    error=(p_fetch.stderr or p_fetch.stdout or f"git fetch exit {p_fetch.returncode}").strip()[:300],
                )
            subprocess.run(
                ["git", *lp_args, "-C", str(dest), "reset", "--hard", "FETCH_HEAD"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30.0,
                check=False,
                env=env,
                creationflags=win_flags,
            )
            return CloneResult(status="updated", spec=spec, local_path=str(dest))

        p_clone = subprocess.run(
            ["git", *lp_args, "clone", "--depth", "1", "--single-branch", "--", effective_url, str(dest)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
            env=env,
            creationflags=win_flags,
        )
        if p_clone.returncode != 0:
            return CloneResult(
                status="failed",
                spec=spec,
                local_path=str(dest),
                error=(p_clone.stderr or p_clone.stdout or f"git clone exit {p_clone.returncode}").strip()[:300],
            )
        return CloneResult(status="cloned", spec=spec, local_path=str(dest))
    except Exception as exc:  # noqa: BLE001
        return CloneResult(
            status="failed",
            spec=spec,
            local_path=str(dest),
            error=str(exc)[:300],
        )


def split_clone_specs(raw_specs: Sequence[str] | None) -> tuple[bool, list[str]]:
    """
    Splits `args.clone_specs` (from `--clone [URL_OR_SLUG]`) into
    `(enable_clone_unlocked, explicit_repo_specs)`.
    """
    enable_unlocked = False
    explicit: list[str] = []
    for item in raw_specs or ():
        s = str(item or "").strip()
        if not s or s == AUTO_UNLOCKED_SENTINEL:
            enable_unlocked = True
        elif s not in explicit:
            explicit.append(s)
    return enable_unlocked, explicit


__all__ = [
    "ALLOWED_CLONE_HOSTS",
    "AUTO_UNLOCKED_SENTINEL",
    "CloneResult",
    "CloneSpec",
    "clone_or_update_repo",
    "parse_clone_spec",
    "split_clone_specs",
]
