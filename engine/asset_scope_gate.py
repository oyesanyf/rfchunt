"""
RFCHunt Pillar 1: Asset Scope & Active Maintenance Gate
======================================================
Enforces pre-submission verification of repository scope and maintenance vitality:
1. Program Scope Matching:
   - Validates that target repository matches explicit in-scope assets declared
     in program policy (`in_scope_repos_json`).
   - Rejects unlisted repos for programs requiring explicit repo scope.
2. Active Maintenance Verification:
   - Scans README, package metadata, and commit history for deprecation/archival notices.
   - Prevents reports on unmaintained/abandoned/retired components (e.g. Ruby #4244460:
     "WEBrick is no longer part of Ruby since Ruby 3.0").
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


_GIT_COMMIT_TS_LOCK = threading.Lock()
_GIT_COMMIT_TS_CACHE: Dict[str, Tuple[float, Optional[int]]] = {}
_GIT_COMMIT_TS_TTL_SEC = 60.0


_DEPRECATION_ARCHIVE_RX = re.compile(
    r"(?:"
    r"\bthis\s+(?:repository|repo|project|package|gem|module|library|sdk|client|tool|plugin)\s+(?:is|has\s+been)\s+(?:now\s+)?(?:archived|deprecated|unmaintained|abandoned|end[- ]of[- ]life|eol|retired|read[- ]only)\b"
    r"|\b(?:repository|repo|project|package|gem|module|library|sdk)\s+(?:status|state)\s*[:=-]\s*(?:archived|deprecated|unmaintained|abandoned|end[- ]of[- ]life|eol|retired)\b"
    r"|(?:^|\n)\s*(?:#{1,3}\s*|>\s*(?:\*\*(?:notice|warning|caution|important):?\*\*\s*)?|\*\*\s*(?:notice|warning|caution|important):?\s*\*\*\s*|\[!?(?:warning|caution|important)\]\s*)(?:deprecated|archived|unmaintained|abandoned|end[- ]of[- ]life)\b(?![^\n]{0,40}\b(?:paths?|flags?|options?|settings?|apis?|endpoints?|methods?|features?|parameters?|configs?)\b)"
    r"|\b(?:this\s+(?:repository|repo|project|package|gem|module|library|sdk)|(?:the\s+)?[a-z0-9._-]+\s+(?:sdk|gem|package|library|repo|repository)|webrick)\s+(?:is\s+)?no\s+longer\s+(?:part\s+of|maintained|supported|developed|in\s+active\s+development|actively\s+maintained)\b"
    r"|\b(?:this\s+(?:repository|repo|project|package|gem|module|library|sdk)|(?:the\s+)?[a-z0-9._-]+\s+(?:sdk|gem|package|library|repo|repository))\s+has\s+been\s+(?:deprecated|archived|retired|superseded|discontinued)\b"
    r")",
    re.IGNORECASE,
)

# Official Ruby bundled gems excluded by HackerOne `ruby` policy (precedent: #4243840 net-smtp N/A, #4244460 webrick)
RUBY_BUNDLED_GEMS = frozenset(
    {
        "abbrev",
        "base64",
        "benchmark",
        "bigdecimal",
        "csv",
        "debug",
        "drb",
        "fiddle",
        "getoptlong",
        "logger",
        "matrix",
        "minitest",
        "mutex_m",
        "net-ftp",
        "net-imap",
        "net-pop",
        "net-smtp",
        "nkf",
        "observer",
        "ostruct",
        "power_assert",
        "prime",
        "pstore",
        "racc",
        "rake",
        "rbs",
        "rdoc",
        "repl_type_completor",
        "resolv-replace",
        "rexml",
        "rinda",
        "rss",
        "syslog",
        "test-unit",
        "typeprof",
        "webrick",
    }
)

# Module / namespace aliases mapping Ruby stdlib class/file mentions back to their bundled gem slug
_RUBY_BUNDLED_GEM_SIGNALS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("net-smtp", re.compile(r"(?:\bnet[-_/]smtp\b|\bNet::SMTP\b|lib/net/smtp\.rb)", re.IGNORECASE)),
    ("net-imap", re.compile(r"(?:\bnet[-_/]imap\b|\bNet::IMAP\b|lib/net/imap\.rb)", re.IGNORECASE)),
    ("net-pop", re.compile(r"(?:\bnet[-_/]pop\b|\bNet::POP(?:3)?\b|lib/net/pop\.rb)", re.IGNORECASE)),
    ("net-ftp", re.compile(r"(?:\bnet[-_/]ftp\b|\bNet::FTP\b|lib/net/ftp\.rb)", re.IGNORECASE)),
    ("webrick", re.compile(r"(?:\bwebrick\b|\bWEBrick::)", re.IGNORECASE)),
    ("rexml", re.compile(r"(?:\brexml\b|\bREXML::)", re.IGNORECASE)),
    ("drb", re.compile(r"(?:\bdruby\b|\bDRb::|(?<![a-z0-9_])lib/drb(?:/|\.rb))", re.IGNORECASE)),
    ("rinda", re.compile(r"(?:\bRinda::|(?<![a-z0-9_])lib/rinda(?:/|\.rb))", re.IGNORECASE)),
    ("rss", re.compile(r"(?:\bRSS::Parser\b|(?<![a-z0-9_])ruby/rss\b|(?<![a-z0-9_])lib/rss(?:/|\.rb))", re.IGNORECASE)),
    ("rdoc", re.compile(r"(?:\bRDoc::|(?<![a-z0-9_])ruby/rdoc\b|(?<![a-z0-9_])lib/rdoc(?:/|\.rb))", re.IGNORECASE)),
    ("rake", re.compile(r"(?:\bRake::|(?<![a-z0-9_])ruby/rake\b|(?<![a-z0-9_])lib/rake(?:/|\.rb))", re.IGNORECASE)),
    ("rbs", re.compile(r"(?:\bRBS::|(?<![a-z0-9_])ruby/rbs\b)", re.IGNORECASE)),
    ("typeprof", re.compile(r"(?:\btypeprof\b|\bTypeProf::)", re.IGNORECASE)),
    ("racc", re.compile(r"(?:\bRacc::|(?<![a-z0-9_])ruby/racc\b)", re.IGNORECASE)),
    ("nkf", re.compile(r"(?:\bNKF::|(?<![a-z0-9_])ruby/nkf\b)", re.IGNORECASE)),
    ("fiddle", re.compile(r"(?:\bFiddle::|(?<![a-z0-9_])ruby/fiddle\b)", re.IGNORECASE)),
    ("pstore", re.compile(r"(?:\bPStore\b|(?<![a-z0-9_])ruby/pstore\b)", re.IGNORECASE)),
    ("bigdecimal", re.compile(r"(?:\bBigDecimal\b|(?<![a-z0-9_])ruby/bigdecimal\b)", re.IGNORECASE)),
    ("csv", re.compile(r"(?:\bCSV::|(?<![a-z0-9_])ruby/csv\b)", re.IGNORECASE)),
    ("minitest", re.compile(r"(?:\bMinitest::|(?<![a-z0-9_])ruby/minitest\b)", re.IGNORECASE)),
    ("test-unit", re.compile(r"(?:\btest[-_]unit\b|\bTest::Unit\b)", re.IGNORECASE)),
    ("power_assert", re.compile(r"\bpower_assert\b", re.IGNORECASE)),
    ("repl_type_completor", re.compile(r"\brepl_type_completor\b", re.IGNORECASE)),
    ("resolv-replace", re.compile(r"\bresolv[-_]replace\b", re.IGNORECASE)),
    ("getoptlong", re.compile(r"\bGetoptLong\b|ruby/getoptlong\b", re.IGNORECASE)),
    ("mutex_m", re.compile(r"\bMutex_m\b|ruby/mutex_m\b", re.IGNORECASE)),
    ("matrix", re.compile(r"(?:ruby/matrix\b|lib/matrix\.rb)", re.IGNORECASE)),
    ("prime", re.compile(r"(?:ruby/prime\b|lib/prime\.rb)", re.IGNORECASE)),
    ("syslog", re.compile(r"(?:\bSyslog::|ruby/syslog\b)", re.IGNORECASE)),
    ("debug", re.compile(r"(?:ruby/debug\b|\bDEBUGGER__)", re.IGNORECASE)),
    ("base64", re.compile(r"(?:ruby/base64\b|lib/base64\.rb)", re.IGNORECASE)),
    ("benchmark", re.compile(r"(?:ruby/benchmark\b|lib/benchmark\.rb)", re.IGNORECASE)),
    ("logger", re.compile(r"(?:ruby/logger\b|lib/logger\.rb)", re.IGNORECASE)),
    ("ostruct", re.compile(r"(?:\bOpenStruct\b|ruby/ostruct\b|lib/ostruct\.rb)", re.IGNORECASE)),
    ("abbrev", re.compile(r"(?:ruby/abbrev\b|lib/abbrev\.rb)", re.IGNORECASE)),
    ("observer", re.compile(r"(?:ruby/observer\b|lib/observer\.rb)", re.IGNORECASE)),
)

_BUNDLED_GEM_POLICY_EXCL_RX = re.compile(
    r"bundled\s+gems?\s+(?:are\s+)?(?:outside\s+(?:the\s+)?scope|out\s+of\s+scope|not\s+(?:in\s+scope|accepted|eligible)|excluded)",
    re.IGNORECASE,
)

# Precedent: ServiceNow #4244478 (TapeAgents local IPC) & #4244016 (AgentLab / Agent X-Ray localhost Gradio UI)
_OSS_DEV_FRAMEWORK_LOCAL_IPC_RX = re.compile(
    r"(?:\bpickle\.loads\b[^.\n]{0,80}(?:/tmp|ipc|unix\s+socket)|"
    r"\bunauthenticated\s+(?:local\s+)?(?:environmentserver|dev[- ]?server)\b|"
    r"\b(?:tapeagents|agentlab|agent_xray|agent\s+x-ray|open[- ]source\s+developer\s+framework|"
    r"self[- ]hosted\s+research\s+framework|open[- ]source\s+[^\n.]{0,30}research\s+project)\b|"
    r"(?:\bgradio\b|\bstreamlit\b)[^.\n]{0,80}(?:\blocalhost\b|127\.0\.0\.1|no\s+login|episode_to_html|srcdoc))",
    re.IGNORECASE,
)
_PROD_INFRA_PROOF_RX = re.compile(
    r"(?:\bproduction\s+(?:infrastructure|endpoint|host|cluster|instance)\b|"
    r"\bhttps?://[a-z0-9.-]+\.(?:service-now|servicenow|prod|corp|cloud)\.[a-z]{2,}\b|"
    r"\bverified_prod_deployment\b)",
    re.IGNORECASE,
)

# Precedent: HackerOne Rails #4244496 / #3757934 (ActiveJob::Serializers deserializing from trusted queue backend)
_TRUSTED_DATASTORE_DESER_RX = re.compile(
    r"(?:\bActiveJob::Serializers\b|\bactive_job/serializers\b|"
    r"\bdeserialize\b[^.\n]{0,90}(?:queue\s+backend|trusted\s+data\s*store|job\s+queue|sidekiq|resque|solid_queue|delayed_job))",
    re.IGNORECASE,
)
_REMOTE_QUEUE_WRITE_PROOF_RX = re.compile(
    r"(?:\bunauthenticated\s+remote\s+queue\s+write\b|\bverified_unauth_queue_injection\b|"
    r"\bremote\s+attacker\s+writes?\s+to\s+queue\b)",
    re.IGNORECASE,
)

# Precedent: HackerOne Oppo #4243926, #4243951, #4244573 (kernel mitigations / bounded primitives without KASAN/dmesg)
_KERNEL_FILE_OR_CTX_RX = re.compile(
    r"(?:\.c\b|drivers/|kernel/|net/oplus|procfs|sysfs|netlink|skb|kasan|android15|linux\s+kernel|kernel\s+driver)",
    re.IGNORECASE,
)
_KERNEL_MITIGATED_PRIMITIVE_RX = re.compile(
    r"(?:\bsnprintf\b[^.\n]{0,80}(?:stack\s+buffer\s+overflow|size_t\s+underflow|heap\s+oob\s+read|heap\s+disclosure)|"
    r"\bvsnprintf\b[^.\n]{0,80}(?:underflow|INT_MAX)|"
    r"\bskb\b[^.\n]{0,80}(?:slab\s+oob\s+read|oob\s+read)|"
    r"\b(?:nla_len|nlattr)\b[^.\n]{0,80}(?:slab\s+oob\s+read|oob\s+read)|"
    r"\bnull(?:\+1)?\s+deref(?:erence)?\b[^.\n]{0,80}(?:oom|memory\s+pressure|kmalloc|kzalloc))",
    re.IGNORECASE,
)
_KERNEL_LARGE_ALLOC_ONLY_RX = re.compile(
    r"(?:\b(?:large|oversized|unbounded|excessive)\s+(?:memory\s+)?alloc(?:ation)?\b|"
    r"\b(?:kmalloc|kzalloc|kvmalloc|vmalloc)\b[^.\n]{0,80}(?:large\s+alloc|allocation\s+size|oom\s+only))",
    re.IGNORECASE,
)

_OEM_HARDWARE_PROGRAM_HANDLES = frozenset(
    {
        "oppo_bbp",
        "coloros",
        "oneplus",
        "qualcomm",
        "mediatek",
        "xiaomi",
        "samsung_mobile",
        "samsung",
        "vivo",
        "realme",
        "huawei",
        "google-vrp-kernel",
    }
)

_DEMO_QUICKSTART_SLUG_RX = re.compile(
    r"(?:^|[/_.-])(?:quickstart|quickstarts|demo|demos|sample|samples|example|examples|"
    r"tutorial|tutorials|playground|workshop|starter[-_]?kit|boilerplate)(?:$|[/_.-])",
    re.IGNORECASE,
)

_OSS_ENTERPRISE_DISCLOSURE_HINTS = (
    "disclosure",
    "servicenow",
)

# Precedent: HackerOne Shopify #4337770 (`Shopify\Utils::getEmbeddedAppUrl()` in deprecated Shopify PHP SDK)
_DEPRECATED_SDK_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "shopify-api-php",
        re.compile(
            r"(?:\bshopify[-_/]api[-_/]php\b|\bshopify\s+php\s+sdk\b|\bShopify\\Utils::getEmbeddedAppUrl\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "explicitly_deprecated_sdk",
        re.compile(
            r"(?:\bdeprecated\s+(?:[a-z0-9._-]+\s+){0,3}(?:sdk|library|package|gem|plugin|client)\b|"
            r"\babandoned\s+(?:composer\s+)?(?:package|sdk|library)\b|"
            r"\b(?:sdk|library|package)\s+(?:is|has\s+been)\s+(?:deprecated|archived|abandoned|end[- ]of[- ]life)\b)",
            re.IGNORECASE,
        ),
    ),
)

_OPEN_REDIRECT_CLAIM_RX = re.compile(
    r"(?:\bopen\s+redirect(?:ion)?\b|\burl\s+authority\s+injection\b|\barbitrary\s+url\s+redirect(?:ion)?\b|\bCWE-601\b)",
    re.IGNORECASE,
)

_CHAINED_REDIRECT_IMPACT_RX = re.compile(
    r"(?:"
    r"\b(?:oauth2?|oidc)\b[^.\n]{0,60}\b(?:callback\s+redirect\s+bypass|redirect_uri\s+bypass|redirect\s+bypass|token\s+(?:theft|leak|steal|exfiltrat|hijack)|authorization\s+code\s+(?:theft|leak|steal|exfiltrat)|access_token\s+(?:theft|leak|steal|exfiltrat|capture)|leaks?\s+(?:oauth\s+)?(?:authorization\s+code|access_token|id_token|token)|steals?\s+(?:oauth\s+)?(?:token|code))\b"
    r"|\bleaks?\s+(?:authorization\s+code|oauth\s+access_token|bearer\s+token|session\s+cookie)\b"
    r"|\bauthorization\s+code\s+(?:theft|leak|steal|exfiltrat)\b"
    r"|\b(?:session|cookie|credential|bearer\s+token|jwt|oauth\s+token)\s+(?:theft|exfiltrat|hijack|steal)\b"
    r"|\baccount\s+takeover\b"
    r"|\bsaml\b[^.\n]{0,60}\b(?:assertion\s+(?:theft|replay|hijack)|token\s+(?:theft|leak)|account\s+takeover)\b"
    r"|\bchained\s+with\b[^.\n]{0,50}\b(?:ssrf|xss|oauth\s+token|rce|ato|account\s+takeover|token\s+theft|credential\s+theft)\b"
    r"|\b169\.254\.169\.254\b|\bremote\s+code\s+execution\b|\bjavascript:\s*execution\b"
    r"|\b(?:stored|reflected|dom)\s+xss\s+(?:verified|executed|confirmed|chain)\b"
    r"|\bssrf\s+(?:to\s+(?:imds|metadata|internal)|verified|confirmed|chain)\b"
    r")",
    re.IGNORECASE,
)

_REDIRECT_NEGATED_OR_SPECULATIVE_CHAIN_RX = re.compile(
    r"(?:\b(?:not|never|no|without|unless(?:\s+it\s+is)?|cannot\s+be|not\s+yet)\s+(?:be\s+)?(?:chained|combined|demonstrated|proven)\b"
    r"|\b(?:could(?:\s+potentially)?|might|may|potentially|theoretically|hypothetical(?:ly)?|if\s+chained)\b[^.\n]{0,45}\b(?:lead\s+to|result\s+in|enable|allow|cause|achieve)\b)",
    re.IGNORECASE,
)

_GIT_ORIGIN_URL_RX = re.compile(
    r"(?:https?://(?:[^/@\s]+@)?|ssh://(?:[^/@\s]+@)?|git@)(?:github\.com|gitlab\.com|bitbucket\.org)[:/](?P<slug>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(?:\s|$|/)",
    re.IGNORECASE,
)


def _normalize_component_token(raw: str) -> str:
    return re.sub(r"[\s/_\\.-]+", " ", str(raw or "").strip().lower()).strip()


def _looks_like_local_fs_path(raw: str) -> bool:
    s = str(raw or "").strip()
    if not s:
        return False
    if re.match(r"^[A-Za-z]:[\\/]", s):
        return True
    if s.startswith(("/", "\\\\", "./", "../", ".\\", "..\\")):
        return True
    return False


def _read_git_origin_repo_slug(root: Path) -> str:
    """
    Pure-Python `.git/config` origin remote parser (zero subprocesses).
    Returns canonical lowercase `owner/repo` when `root` is a git checkout with a
    GitHub/GitLab/Bitbucket remote, or `""` otherwise.
    """
    try:
        dot_git = root / ".git"
        git_dir: Optional[Path] = None
        if dot_git.is_dir():
            git_dir = dot_git
        elif dot_git.is_file():
            raw = dot_git.read_text(encoding="utf-8", errors="ignore").strip()
            if raw.lower().startswith("gitdir:"):
                rel = raw.split(":", 1)[1].strip()
                cand = Path(rel)
                git_dir = cand if cand.is_absolute() else (root / cand).resolve(strict=False)
        if git_dir is None or not git_dir.is_dir():
            return ""
        cfg_file = git_dir / "config"
        if not cfg_file.is_file():
            commondir = git_dir / "commondir"
            if commondir.is_file():
                cd_rel = commondir.read_text(encoding="utf-8", errors="ignore").strip()
                if cd_rel:
                    cd_p = Path(cd_rel)
                    cfg_file = (cd_p if cd_p.is_absolute() else (git_dir / cd_p).resolve(strict=False)) / "config"
        if not cfg_file.is_file():
            return ""
        txt = cfg_file.read_text(encoding="utf-8", errors="ignore")[:32_768]
        # Prefer [remote "origin"], falling back to first git remote URL
        in_origin = False
        first_fallback = ""
        for line in txt.splitlines():
            st = line.strip()
            if st.startswith("["):
                in_origin = st.lower() == '[remote "origin"]'
                continue
            if st.lower().startswith("url") and "=" in st:
                url_val = st.split("=", 1)[1].strip()
                m = _GIT_ORIGIN_URL_RX.search(url_val)
                if m:
                    slug = m.group("slug").strip("/").lower()
                    if in_origin:
                        return slug
                    if not first_fallback:
                        first_fallback = slug
        return first_fallback
    except OSError:
        return ""


def _extract_canonical_repo_slug(raw: str) -> str:
    s = str(raw or "").strip().replace("\\", "/")
    if not s:
        return ""
    m = _GIT_ORIGIN_URL_RX.search(s)
    if m:
        return m.group("slug").strip("/").lower()
    low = s.rstrip("/").removesuffix(".git").lower()
    for host in ("github.com/", "gitlab.com/", "bitbucket.org/"):
        if host in low:
            tail = low.split(host, 1)[-1].strip("/")
            parts = [p for p in tail.split("/") if p]
            if len(parts) >= 2:
                return f"{parts[0]}/{parts[1]}"
            return tail
    return low


def _repo_matches_in_scope_targets(
    *,
    git_slug: str,
    ident: str,
    root_name: str,
    in_scope_repos: Sequence[str],
) -> bool:
    """
    Matches a repository against declared `in_scope_repos` using canonical `owner/repo`
    remote origin slugs first (supporting `owner/*` org wildcards), while failing closed
    on owner mismatch when a real git origin slug is present.
    """
    norm_targets = [_extract_canonical_repo_slug(str(r)) for r in in_scope_repos if str(r or "").strip()]
    norm_targets = [t for t in norm_targets if t]
    if not norm_targets:
        return True

    candidates: List[str] = []
    if git_slug:
        candidates.append(git_slug.lower())
    if ident and not _looks_like_local_fs_path(ident):
        c_ident = _extract_canonical_repo_slug(ident)
        if c_ident and c_ident not in candidates:
            candidates.append(c_ident)
    if not candidates and root_name:
        candidates.append(root_name.strip().lower())

    for cand in candidates:
        cand_has_owner = "/" in cand
        for target in norm_targets:
            if target.endswith("/*"):
                prefix = target[:-1]  # "owner/"
                if cand_has_owner and cand.startswith(prefix):
                    return True
                continue
            if cand == target:
                return True
            if cand_has_owner:
                # Strict owner/repo match when both carry owner; never match `evil/s2n-tls` to `aws/s2n-tls`
                if "/" not in target and cand.split("/")[-1] == target:
                    return True
            else:
                # Non-git local folder name (no owner info available): match exact repo leaf
                if target.split("/")[-1] == cand:
                    return True
    return False


def normalize_local_capabilities(local_capabilities: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Normalizes local verification capability flags (fail-closed on physical OEM hardware)."""
    caps = dict(local_capabilities or {})
    has_hw = bool(caps.get("has_physical_oem_device", False))
    has_kasan = bool(caps.get("has_kasan_dmesg", has_hw))
    return {
        "has_physical_oem_device": has_hw,
        "has_kasan_dmesg": has_kasan,
        "has_static_semantic_scanners": bool(caps.get("has_static_semantic_scanners", True)),
        "has_local_runtime_harness": bool(caps.get("has_local_runtime_harness", True)),
        "has_authorized_live_web": bool(caps.get("has_authorized_live_web", False)),
        "has_mobile_emulator": bool(caps.get("has_mobile_emulator", False)),
    }


@dataclass
class AssetScopeVerdict:
    """Verdict on repository scope validity and active maintenance status."""

    repo_identifier: str
    program_handle: str
    in_scope: bool
    actively_maintained: bool
    verdict: str  # ASSET_QUALIFIED | ASSET_OUT_OF_SCOPE | ASSET_DEPRECATED_OR_ARCHIVED
    last_commit_utc: Optional[str] = None
    age_days: Optional[float] = None
    matched_deprecation_notice: str = ""
    rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AssetScopeGate:
    """Verifies that a repository is both explicitly in-scope and actively maintained."""

    @classmethod
    def evaluate_asset(
        cls,
        repo_path: Union[str, Path],
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        github_repo: str = "",
    ) -> AssetScopeVerdict:
        root = Path(repo_path).resolve()
        prog = program_meta or {}
        handle = str(prog.get("handle") or "").strip().lower()

        git_slug = _read_git_origin_repo_slug(root) if root.is_dir() else ""
        explicit_repo = str(github_repo or "").strip()
        if explicit_repo and not _looks_like_local_fs_path(explicit_repo):
            ident = explicit_repo
        elif git_slug:
            ident = git_slug
        else:
            ident = root.name
        in_scope_repos_raw = prog.get("in_scope_repos_json") or prog.get("in_scope_repos") or []
        if isinstance(in_scope_repos_raw, str):
            try:
                in_scope_repos = json.loads(in_scope_repos_raw)
            except Exception:
                in_scope_repos = []
        else:
            in_scope_repos = list(in_scope_repos_raw)

        # 1. In-Scope Validation (explicit in-scope repo list + Ruby bundled-gem exclusion)
        in_scope = True
        explicitly_in_scope = False
        rationale_bits: List[str] = []

        if in_scope_repos:
            matched = _repo_matches_in_scope_targets(
                git_slug=git_slug,
                ident=ident,
                root_name=root.name,
                in_scope_repos=in_scope_repos,
            )
            if matched:
                explicitly_in_scope = True
            else:
                in_scope = False

        bundled_gem_hit: Optional[str] = None
        if not explicitly_in_scope:
            bundled_gem_hit = cls.detect_ruby_bundled_gem(
                f"{ident} {root.name}",
                program_handle=handle,
                policy_text=str(prog.get("policy_text") or ""),
            )
            if bundled_gem_hit:
                in_scope = False
                rationale_bits.append(
                    f"Repository '{ident}' maps to Ruby bundled gem '{bundled_gem_hit}', which is outside HackerOne "
                    f"'ruby' program scope (precedent: #4243840). Submit via https://github.com/ruby/{bundled_gem_hit}/security/advisories/new."
                )

        if not in_scope and not bundled_gem_hit:
            rationale_bits.append(f"Repository '{ident}' not found in program in-scope list ({len(in_scope_repos)} declared assets).")

        # 2. Deprecation / Archival Notice Scan in README & package configs (incl. PHP composer.json)
        deprecation_found = ""
        doc_candidates = (
            "README.md",
            "README",
            "readme.markdown",
            "README.rst",
            "README.txt",
            "composer.json",
            "package.json",
            "pyproject.toml",
            "Cargo.toml",
            "SECURITY.md",
        )
        for doc_name in doc_candidates:
            p = root / doc_name
            if p.is_file():
                try:
                    txt = p.read_text(encoding="utf-8", errors="ignore")[:12_000]
                    if doc_name == "composer.json":
                        try:
                            cj = json.loads(txt)
                            if isinstance(cj, dict) and cj.get("abandoned"):
                                repl = cj.get("abandoned")
                                detail = f"abandoned={repl!r}" if isinstance(repl, str) else "abandoned=true"
                                deprecation_found = f"composer.json: '{detail}'"
                                break
                        except Exception:
                            pass
                    m = _DEPRECATION_ARCHIVE_RX.search(txt)
                    if m:
                        deprecation_found = f"{doc_name}: '{m.group(0).strip()}'"
                        break
                except OSError:
                    continue

        # 3. Commit Recency Check (via git log if available, cached 60s per repo with bounded timeout)
        last_commit_iso: Optional[str] = None
        age_days: Optional[float] = None
        if (root / ".git").exists():
            cache_key = str(root.resolve(strict=False)).lower() if os.name == "nt" else str(root.resolve(strict=False))
            now_mono = time.monotonic()
            ts: Optional[int] = None
            cache_hit = False
            with _GIT_COMMIT_TS_LOCK:
                cached = _GIT_COMMIT_TS_CACHE.get(cache_key)
                if cached is not None and (now_mono - cached[0]) < _GIT_COMMIT_TS_TTL_SEC:
                    ts = cached[1]
                    cache_hit = True
            if not cache_hit:
                try:
                    from engine.host_containment import silent_subprocess_run

                    res = silent_subprocess_run(
                        ["git", "log", "-1", "--format=%ct"],
                        cwd=str(root),
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=15.0,
                    )
                    if res.returncode == 0 and res.stdout.strip().isdigit():
                        ts = int(res.stdout.strip())
                except Exception:
                    ts = None
                with _GIT_COMMIT_TS_LOCK:
                    if len(_GIT_COMMIT_TS_CACHE) > 256:
                        _GIT_COMMIT_TS_CACHE.clear()
                    _GIT_COMMIT_TS_CACHE[cache_key] = (now_mono, ts)
            if ts is not None:
                dt = datetime.fromtimestamp(ts, tz=timezone.utc)
                last_commit_iso = dt.isoformat()
                age_days = (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0

        # Evaluate vitality
        actively_maintained = True
        if deprecation_found:
            actively_maintained = False
            rationale_bits.append(f"Deprecation/archival notice detected ({deprecation_found}).")
        elif age_days is not None and age_days > 730:  # > 2 years no commits
            actively_maintained = False
            rationale_bits.append(f"Inactive commit history ({age_days:.0f} days since last commit).")

        # Compute final verdict
        if bundled_gem_hit:
            v_str = "ASSET_BUNDLED_GEM_OUT_OF_SCOPE"
        elif not in_scope:
            v_str = "ASSET_OUT_OF_SCOPE"
        elif not actively_maintained:
            v_str = "ASSET_DEPRECATED_OR_ARCHIVED"
        else:
            v_str = "ASSET_QUALIFIED"

        if not rationale_bits:
            rationale_bits.append("Repository is actively maintained and explicitly in-scope.")

        return AssetScopeVerdict(
            repo_identifier=ident,
            program_handle=handle,
            in_scope=in_scope,
            actively_maintained=actively_maintained,
            verdict=v_str,
            last_commit_utc=last_commit_iso,
            age_days=round(age_days, 1) if age_days is not None else None,
            matched_deprecation_notice=deprecation_found,
            rationale="; ".join(rationale_bits),
        )

    @classmethod
    def detect_ruby_bundled_gem(
        cls,
        text: str,
        *,
        program_handle: str = "",
        policy_text: str = "",
    ) -> Optional[str]:
        """
        Detects whether a finding or repository targets a Ruby bundled gem when
        evaluating against HackerOne `ruby` (or any policy excluding bundled gems).
        Precedent: HackerOne Ruby #4243840 (`net-smtp` closed N/A -> route to
        `https://github.com/ruby/net-smtp/security/advisories/new`).
        """
        handle = str(program_handle or "").strip().lower()
        policy = str(policy_text or "")
        applies = handle == "ruby" or bool(_BUNDLED_GEM_POLICY_EXCL_RX.search(policy))
        if not applies:
            return None

        blob = str(text or "").strip()
        if not blob:
            return None

        # 1. Exact slug check on repo/path tokens (e.g. "ruby/net-smtp", "net-smtp")
        norm_low = blob.lower().replace("\\", "/")
        for tok in re.split(r"[\s,;|()\[\]{}]+", norm_low):
            leaf = tok.rstrip("/").split("/")[-1]
            if leaf.endswith(".gemspec"):
                leaf = leaf[: -len(".gemspec")]
            if leaf in RUBY_BUNDLED_GEMS:
                return leaf

        # 2. Ruby module / file-path pattern check (e.g. Net::SMTP, lib/net/smtp.rb)
        for gem_slug, rx in _RUBY_BUNDLED_GEM_SIGNALS:
            if rx.search(blob):
                return gem_slug
        return None

    @classmethod
    def check_bundled_gem_exclusion(
        cls,
        finding: Dict[str, Any],
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        policy_text: str = "",
    ) -> Optional[Dict[str, Any]]:
        """
        Proactive blocking gate for Ruby bundled gems (HackerOne Ruby #4243840).
        Returns a rejection verdict dict with the exact upstream GitHub Security
        Advisory URL when triggered, or None when eligible.
        """
        prog = program_meta or {}
        handle = str(prog.get("handle") or finding.get("program_handle") or "").strip().lower()
        eff_policy = policy_text or str(prog.get("policy_text") or "")
        search_blob = " ".join(
            [
                str(finding.get("asset_identifier") or ""),
                str(finding.get("repo_identifier") or ""),
                str(finding.get("github_repo") or ""),
                str(finding.get("file_path") or finding.get("file") or ""),
                str(finding.get("title") or ""),
                str(finding.get("rule_id") or ""),
                str(finding.get("description") or "")[:1200],
            ]
        )
        gem_slug = cls.detect_ruby_bundled_gem(
            search_blob,
            program_handle=handle,
            policy_text=eff_policy,
        )
        if not gem_slug:
            return None

        advisory_url = f"https://github.com/ruby/{gem_slug}/security/advisories/new"
        return {
            "is_eligible": False,
            "verdict": "OUT_OF_SCOPE_BUNDLED_GEM",
            "matched_gem": gem_slug,
            "upstream_advisory_url": advisory_url,
            "rationale": (
                f"Target component '{gem_slug}' is a Ruby bundled gem, which is explicitly outside the scope "
                f"of the HackerOne 'ruby' program (precedent: #4243840). Do NOT submit to HackerOne 'ruby'; "
                f"route directly to {advisory_url}."
            ),
            "recommended_action": "upstream_github_security_advisory",
        }

    @classmethod
    def check_oss_dev_framework_exclusion(
        cls,
        finding: Dict[str, Any],
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        policy_text: str = "",
    ) -> Optional[Dict[str, Any]]:
        """
        Proactive gate preventing enterprise BBP Informative closures on self-hosted
        open-source developer frameworks without verified corporate production impact
        (precedent: ServiceNow #4244478 `ServiceNow/TapeAgents`).
        """
        prog = program_meta or {}
        handle = str(prog.get("handle") or finding.get("program_handle") or "").strip().lower()
        blob = " ".join(
            [
                str(finding.get("asset_identifier") or ""),
                str(finding.get("file_path") or finding.get("file") or ""),
                str(finding.get("title") or ""),
                str(finding.get("description") or "")[:1500],
            ]
        )
        if not _OSS_DEV_FRAMEWORK_LOCAL_IPC_RX.search(blob):
            return None
        has_prod_proof = bool(finding.get("verified_prod_deployment")) or bool(_PROD_INFRA_PROOF_RX.search(blob))
        if has_prod_proof:
            return None
        # Only gate enterprise/disclosure BBPs (or explicit policy text requiring prod infrastructure)
        eff_policy = (policy_text or str(prog.get("policy_text") or "")).lower()
        requires_prod = (
            "disclosure" in handle
            or "servicenow" in handle
            or "production infrastructure" in eff_policy
            or "customer-facing" in eff_policy
            or bool(re.search(r"\b(?:tapeagents|agentlab)\b", blob, re.IGNORECASE))
        )
        if not requires_prod:
            return None
        return {
            "is_eligible": False,
            "verdict": "OUT_OF_SCOPE_OSS_DEV_FRAMEWORK",
            "rationale": (
                "Finding targets local IPC / localhost research UI or self-hosted endpoints in an open-source "
                "developer/research project without verified proof of impact on corporate production infrastructure "
                "(precedent: ServiceNow #4244478 TapeAgents & #4244016 AgentLab). Route to public GitHub issue/PR."
            ),
            "recommended_action": "github_hardening_pr",
        }

    @classmethod
    def check_trusted_datastore_exclusion(
        cls,
        finding: Dict[str, Any],
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        policy_text: str = "",
    ) -> Optional[Dict[str, Any]]:
        """
        Proactive gate preventing N/A closures when deserialization/reads assume an
        attacker already controls an internal trusted queue/datastore backend without
        an unauthenticated remote write vector (precedent: Rails #4244496 / #3757934).
        """
        blob = " ".join(
            [
                str(finding.get("file_path") or finding.get("file") or ""),
                str(finding.get("title") or ""),
                str(finding.get("description") or "")[:1500],
            ]
        )
        if not _TRUSTED_DATASTORE_DESER_RX.search(blob):
            return None
        if bool(finding.get("verified_unauth_queue_injection")) or _REMOTE_QUEUE_WRITE_PROOF_RX.search(blob):
            return None
        return {
            "is_eligible": False,
            "verdict": "OUT_OF_SCOPE_TRUSTED_DATASTORE",
            "rationale": (
                "Finding targets deserialization from an internal queue/backend treated as a trusted data store "
                "without proving a remote unauthenticated write path into that backend "
                "(precedent: Rails #4244496 / #3757934 closed N/A). Do not submit to HackerOne."
            ),
            "recommended_action": "github_hardening_pr",
        }

    @classmethod
    def check_kernel_mitigated_primitive_exclusion(
        cls,
        finding: Dict[str, Any],
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        policy_text: str = "",
    ) -> Optional[Dict[str, Any]]:
        """
        Proactive gate preventing Informative closures on static Linux/Android kernel
        primitives already neutralized by modern kernel mitigations (e.g. `vsnprintf`
        `size > INT_MAX` guard, Netlink `nlmsg_len <= skb->len` intra-skb bounds, or
        non-attacker-controlled OOM NULL deref) when no physical on-device KASAN/dmesg
        trace exists (precedent: Oppo #4243926, #4243951, #4244573).
        """
        has_hw_trace = bool(
            finding.get("hardware_dmesg_verified")
            or finding.get("kasan_trace_verified")
            or finding.get("fault_injection_verified")
            or int(finding.get("evidence_level") or 0) >= 4
        )
        if has_hw_trace:
            return None
        blob = " ".join(
            [
                str(finding.get("file_path") or finding.get("file") or ""),
                str(finding.get("title") or ""),
                str(finding.get("description") or "")[:1500],
            ]
        )
        if _KERNEL_FILE_OR_CTX_RX.search(blob) and _KERNEL_LARGE_ALLOC_ONLY_RX.search(blob):
            return {
                "is_eligible": False,
                "verdict": "OUT_OF_SCOPE_LARGE_ALLOC_UNPROVEN",
                "rationale": (
                    "A large allocation alone does not establish a vulnerability. Validate error-handling "
                    "failure paths with kernel fault injection (`failslab`/`fail_page_alloc`) and KASAN/dmesg "
                    "proof before submitting to HackerOne."
                ),
                "recommended_action": "hold_do_not_submit",
            }
        if not (_KERNEL_FILE_OR_CTX_RX.search(blob) and _KERNEL_MITIGATED_PRIMITIVE_RX.search(blob)):
            return None
        return {
            "is_eligible": False,
            "verdict": "OUT_OF_SCOPE_KERNEL_MITIGATED",
            "rationale": (
                "Static kernel primitive (`snprintf` underflow, intra-`skb` Netlink OOB read, or OOM NULL deref) "
                "lacks on-device KASAN/dmesg proof and is commonly neutralized by modern kernel bounds/SELinux "
                "(precedent: Oppo #4243926, #4243951, #4244573). Hold locally until physical device PoC exists."
            ),
            "recommended_action": "hold_do_not_submit",
        }

    @classmethod
    def check_deprecated_sdk_exclusion(
        cls,
        finding: Dict[str, Any],
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        policy_text: str = "",
        discovered_rules: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Proactive gate preventing Informative closures on deprecated/archived/abandoned
        SDKs and helper libraries (precedent: Shopify #4337770 `shopify-api-php` /
        `Shopify\\Utils::getEmbeddedAppUrl()`, Ruby #4244460 WEBrick).
        """
        if bool(finding.get("asset_deprecated")) or bool(finding.get("deprecated_sdk")):
            return {
                "is_eligible": False,
                "verdict": "OUT_OF_SCOPE_DEPRECATED_SDK",
                "matched_component": str(finding.get("asset_identifier") or finding.get("file_path") or "deprecated_sdk"),
                "rationale": (
                    "Target component is marked as a deprecated/archived SDK or retired library "
                    "(precedent: Shopify #4337770 deprecated Shopify PHP SDK). Route to GitHub PR or hold."
                ),
                "recommended_action": "github_hardening_pr",
            }
        blob = " ".join(
            [
                str(finding.get("asset_identifier") or ""),
                str(finding.get("repo_identifier") or ""),
                str(finding.get("github_repo") or ""),
                str(finding.get("file_path") or finding.get("file") or ""),
                str(finding.get("title") or ""),
                str(finding.get("description") or "")[:1500],
            ]
        )
        for comp_name, rx in _DEPRECATED_SDK_PATTERNS:
            if rx.search(blob):
                return {
                    "is_eligible": False,
                    "verdict": "OUT_OF_SCOPE_DEPRECATED_SDK",
                    "matched_component": comp_name,
                    "rationale": (
                        f"Finding targets deprecated/abandoned SDK component `{comp_name}` "
                        "(precedent: Shopify #4337770 deprecated Shopify PHP SDK). "
                        "Do not submit to HackerOne; route to GitHub hardening PR or skip."
                    ),
                    "recommended_action": "github_hardening_pr",
                }
        if isinstance(discovered_rules, dict):
            blob_low = blob.lower()
            blob_norm = _normalize_component_token(blob)
            for comp in discovered_rules.get("deprecated_components") or ():
                tok = str(comp or "").strip()
                tok_norm = _normalize_component_token(tok)
                if len(tok) >= 6 and (
                    tok.lower() in blob_low
                    or (len(tok_norm) >= 6 and f" {tok_norm} " in f" {blob_norm} ")
                ):
                    return {
                        "is_eligible": False,
                        "verdict": "OUT_OF_SCOPE_DEPRECATED_SDK",
                        "matched_component": tok,
                        "rationale": (
                            f"Finding matches email-discovered deprecated component `{tok}`. "
                            "Do not submit to HackerOne."
                        ),
                        "recommended_action": "github_hardening_pr",
                    }
        return None

    @classmethod
    def check_unchained_open_redirect_exclusion(
        cls,
        finding: Dict[str, Any],
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        policy_text: str = "",
    ) -> Optional[Dict[str, Any]]:
        """
        Proactive gate rejecting unchained open redirects / URL authority injection
        (`CWE-601`) unless chained with a verified high-impact vulnerability (OAuth
        token theft, SSRF, XSS, session/credential exfiltration, or ATO).
        Precedent: Shopify #4337770 Informative closure & Shopify Ineligible Issues policy.
        """
        title = str(finding.get("title") or "")
        desc = str(finding.get("description") or "")[:1500]
        cwe = str(finding.get("weakness_cwe") or finding.get("cwe") or "").upper()
        rule_id = str(finding.get("rule_id") or "")
        blob = " ".join([rule_id, title, cwe, desc])
        if not _OPEN_REDIRECT_CLAIM_RX.search(blob):
            return None
        if bool(finding.get("chained_impact_verified")) or bool(finding.get("chained_vulnerability_verified")):
            return None
        # Check sentence-by-sentence so negated/speculative prose ("not chained with XSS",
        # "could potentially lead to SSRF") never bypasses the unchained open-redirect gate.
        has_concrete_chain = False
        for segment in re.split(r"(?:[\r\n]+|(?<=[.!?])\s+)", blob):
            seg = segment.strip()
            if not seg:
                continue
            if _CHAINED_REDIRECT_IMPACT_RX.search(seg) and not _REDIRECT_NEGATED_OR_SPECULATIVE_CHAIN_RX.search(seg):
                has_concrete_chain = True
                break
        if has_concrete_chain:
            return None
        return {
            "is_eligible": False,
            "verdict": "OUT_OF_SCOPE_UNCHAINED_OPEN_REDIRECT",
            "rationale": (
                "Unchained open redirect / URL authority injection (CWE-601) without a verified "
                "chained security vulnerability (e.g., OAuth token theft, SSRF, XSS, or account takeover) "
                "is explicitly ineligible on HackerOne programs (precedent: Shopify #4337770). "
                "Route to public GitHub hardening PR or prove a concrete exploit chain."
            ),
            "recommended_action": "github_hardening_pr",
        }

    @classmethod
    def check_testing_freeze_exclusion(
        cls,
        finding: Dict[str, Any],
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        reports_dir: Union[str, Path] = "reports",
        discovered_rules: Optional[Dict[str, Any]] = None,
        now: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Blocks scanning/drafting/submission against programs currently observing an active
        testing freeze (precedent: Manulife Year-End Testing Freeze Dec 22, 2026 - Jan 7, 2027).
        """
        prog = program_meta or {}
        handle = str(prog.get("handle") or finding.get("program_handle") or "").strip().lower()
        if bool(prog.get("testing_freeze_active")) or bool(finding.get("testing_freeze_active")):
            return {
                "is_eligible": False,
                "verdict": "BLOCKED_PROGRAM_TESTING_FREEZE",
                "program_handle": handle,
                "rationale": (
                    f"Program '{handle or 'target'}' is currently in an active testing freeze; "
                    "all testing and reporting must remain paused until the freeze window ends."
                ),
                "recommended_action": "hold_testing_freeze",
            }
        if not handle:
            return None
        try:
            from engine.gmail_h1_rl_ingester import is_program_in_testing_freeze

            active_freeze = is_program_in_testing_freeze(
                handle,
                reports_dir=reports_dir,
                now=now,
                discovered_rules=discovered_rules,
            )
        except Exception:
            active_freeze = None
        if active_freeze is None:
            return None
        return {
            "is_eligible": False,
            "verdict": "BLOCKED_PROGRAM_TESTING_FREEZE",
            "program_handle": handle,
            "freeze_start_utc": str(active_freeze.get("freeze_start_utc") or ""),
            "freeze_end_utc": str(active_freeze.get("freeze_end_utc") or ""),
            "rationale": (
                f"Program '{handle}' is in an active email-announced testing freeze "
                f"({active_freeze.get('freeze_start_utc') or '?'} to {active_freeze.get('freeze_end_utc') or '?'}). "
                "Reports for activity during the freeze are closed as Not Applicable; pause all testing."
            ),
            "recommended_action": "hold_testing_freeze",
        }

    @classmethod
    def evaluate_finding_scope_and_dos(
        cls,
        finding: Dict[str, Any],
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        policy_text: str = "",
        reports_dir: Union[str, Path] = "reports",
        discovered_rules: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Gate 3: Enforces scope boundaries (including active program testing freezes,
        deprecated/abandoned SDKs, unchained open redirects, Ruby bundled-gem exclusions,
        self-hosted OSS dev/research frameworks, trusted backend datastores, and
        unverified kernel-mitigated primitives) and filters unamplified DoS.
        Returns dict with is_eligible, verdict, rationale, and recommended_action.
        """
        eff_rules = discovered_rules
        if eff_rules is None:
            try:
                from engine.gmail_h1_rl_ingester import load_discovered_h1_email_rules

                eff_rules = load_discovered_h1_email_rules(reports_dir=reports_dir)
            except Exception:
                eff_rules = None

        freeze_verdict = cls.check_testing_freeze_exclusion(
            finding,
            program_meta,
            reports_dir=reports_dir,
            discovered_rules=eff_rules,
        )
        if freeze_verdict is not None:
            return freeze_verdict

        deprecated_verdict = cls.check_deprecated_sdk_exclusion(
            finding,
            program_meta,
            policy_text=policy_text,
            discovered_rules=eff_rules,
        )
        if deprecated_verdict is not None:
            return deprecated_verdict

        redirect_verdict = cls.check_unchained_open_redirect_exclusion(
            finding, program_meta, policy_text=policy_text
        )
        if redirect_verdict is not None:
            return redirect_verdict

        bundled_verdict = cls.check_bundled_gem_exclusion(finding, program_meta, policy_text=policy_text)
        if bundled_verdict is not None:
            return bundled_verdict

        oss_verdict = cls.check_oss_dev_framework_exclusion(finding, program_meta, policy_text=policy_text)
        if oss_verdict is not None:
            return oss_verdict

        datastore_verdict = cls.check_trusted_datastore_exclusion(finding, program_meta, policy_text=policy_text)
        if datastore_verdict is not None:
            return datastore_verdict

        kernel_mit_verdict = cls.check_kernel_mitigated_primitive_exclusion(finding, program_meta, policy_text=policy_text)
        if kernel_mit_verdict is not None:
            return kernel_mit_verdict

        title = str(finding.get("title") or "")
        cwe = str(finding.get("weakness_cwe") or finding.get("cwe") or "").upper()
        blob = f"{title} {finding.get('description', '')}".lower()

        # Check for unamplified DoS
        is_dos_cwe = any(c in cwe for c in ("CWE-400", "CWE-770", "CWE-248", "CWE-476", "CWE-754"))
        is_dos_text = bool(re.search(r"\b(denial of service|dos|crash|panic|abort|unhandled exception|infinite loop)\b", blob))
        has_rce_or_leak = bool(re.search(r"\b(remote code execution|rce|arbitrary write|memory disclosure|leak|uninitialized)\b", blob))

        if (is_dos_cwe or is_dos_text) and not has_rce_or_leak:
            amp = float(finding.get("amplification_factor", 1.0) or 1.0)
            mem_gb = float(finding.get("memory_exhaustion_gb", 0.0) or 0.0)
            if amp < 10.0 and mem_gb < 4.0:
                return {
                    "is_eligible": False,
                    "verdict": "OUT_OF_SCOPE_DOS",
                    "rationale": (
                        f"Finding is a localized crash/DoS without verified >=10x resource amplification "
                        f"or >=4 GiB memory exhaustion. Most bug bounty programs explicitly exclude DoS. "
                        f"Route to public GitHub PR or defense-in-depth fix."
                    ),
                    "recommended_action": "github_hardening_pr",
                }

        return {
            "is_eligible": True,
            "verdict": "QUALIFIED_SCOPE",
            "rationale": "Finding satisfies program vulnerability class scope.",
            "recommended_action": "proceed",
        }

    @classmethod
    def is_evidence_tier_achievable(
        cls,
        program_meta: Optional[Dict[str, Any]] = None,
        *,
        local_capabilities: Optional[Dict[str, Any]] = None,
        target_repo: str = "",
        repo_path: Optional[Union[str, Path]] = None,
        finding: Optional[Dict[str, Any]] = None,
        reports_dir: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        """
        Pre-scan capability & scope disqualifier (M3 -> M6 Contract).

        Determines whether a target program/repository can realistically produce a
        triage-eligible report given local capabilities BEFORE spending scan/draft compute:
          1. Disqualifies Level-4 physical-hardware-only targets (`oppo_bbp` / Android kernel drivers)
             when physical on-device KASAN/dmesg logs are unavailable locally.
          2. Disqualifies out-of-scope demo/quickstart/example/sample repositories.
          3. Disqualifies Ruby bundled gems / stdlib modules excluded by program policy.
          4. Disqualifies non-production OSS repos on enterprise prod-only disclosure programs.
          5. Disqualifies deprecated/archived local checkouts.
        """
        prog = dict(program_meta or {})
        caps = normalize_local_capabilities(local_capabilities)
        handle = str(prog.get("handle") or (finding or {}).get("program_handle") or "").strip().lower()
        policy_text = str(prog.get("policy_text") or prog.get("scope_summary") or prog.get("notes") or "")
        policy_low = policy_text.lower()

        achievable_tier = (
            4
            if (caps["has_physical_oem_device"] or caps["has_kasan_dmesg"])
            else (3 if caps["has_local_runtime_harness"] else 2)
        )

        # Normalize declared in-scope repos
        raw_in_repos = prog.get("in_scope_repos_json") or prog.get("in_scope_repos") or []
        if isinstance(raw_in_repos, str):
            try:
                in_scope_repos = [str(x).strip() for x in json.loads(raw_in_repos) if str(x or "").strip()]
            except Exception:
                in_scope_repos = []
        else:
            in_scope_repos = [str(x).strip() for x in raw_in_repos if str(x or "").strip()]

        raw_target_repo = str(target_repo or "").strip()
        git_slug = ""
        if repo_path is not None and Path(repo_path).is_dir():
            git_slug = _read_git_origin_repo_slug(Path(repo_path).resolve())
        if raw_target_repo and not _looks_like_local_fs_path(raw_target_repo):
            norm_target_repo = raw_target_repo
        elif git_slug:
            norm_target_repo = git_slug
        elif repo_path is not None:
            norm_target_repo = Path(repo_path).name
        else:
            norm_target_repo = Path(raw_target_repo).name if raw_target_repo else ""
        target_slug = _extract_canonical_repo_slug(norm_target_repo)

        finding_blob = " ".join(
            [
                str((finding or {}).get("asset_identifier") or ""),
                str((finding or {}).get("file_path") or (finding or {}).get("file") or ""),
                str((finding or {}).get("title") or ""),
                str((finding or {}).get("description") or "")[:800],
            ]
        )
        combined_ctx = f"{handle} {norm_target_repo} {finding_blob}".strip()

        disq_reasons: List[str] = []
        recommended_action = "proceed"

        # 0. Active email-announced testing freeze check when reports_dir or flag provided
        if reports_dir is not None or bool(prog.get("testing_freeze_active")):
            frz_chk = cls.check_testing_freeze_exclusion(
                finding or {},
                prog,
                reports_dir=reports_dir if reports_dir is not None else "reports",
            )
            if frz_chk is not None:
                disq_reasons.append("program_testing_freeze_active")
                recommended_action = "hold_testing_freeze"

        # 1. Level-4 Physical Hardware Requirement check
        explicit_min_std = prog.get("min_evidence_standard")
        has_non_hw_surface = bool(
            int(prog.get("wildcard_count") or 0) > 0
            or int(prog.get("api_asset_count") or 0) > 0
            or int(prog.get("ai_asset_count") or 0) > 0
        )
        is_oem_handle = handle in _OEM_HARDWARE_PROGRAM_HANDLES or any(
            h in handle for h in ("oppo", "qualcomm", "mediatek", "samsung_mobile", "oneplus", "xiaomi", "vivo", "realme")
        )
        is_kernel_target = bool(_KERNEL_FILE_OR_CTX_RX.search(f"{norm_target_repo} {finding_blob}"))
        if explicit_min_std is not None and int(explicit_min_std) >= 4:
            required_tier = 4
        elif (is_oem_handle and not has_non_hw_surface) or is_kernel_target:
            required_tier = 4
        else:
            required_tier = 3

        if required_tier >= 4 and achievable_tier < 4:
            disq_reasons.append("level4_physical_hardware_required_unavailable_locally")
            recommended_action = "skip_pre_scan"

        # 2. Out-of-scope demo / quickstart / example / sample repository check
        if norm_target_repo and _DEMO_QUICKSTART_SLUG_RX.search(target_slug):
            explicitly_listed = any(
                target_slug == r.rstrip("/").removesuffix(".git").lower().split("github.com/")[-1]
                for r in in_scope_repos
                if "*" not in r
            )
            if not explicitly_listed:
                disq_reasons.append("out_of_scope_demo_or_quickstart_repo")
                if recommended_action == "proceed":
                    recommended_action = "skip_pre_scan"

        # 3. Ruby bundled gem / stdlib exclusion
        bundled_gem = cls.detect_ruby_bundled_gem(
            combined_ctx,
            program_handle=handle,
            policy_text=policy_text,
        )
        if bundled_gem:
            disq_reasons.append(f"bundled_gem_stdlib_out_of_scope:{bundled_gem}")
            recommended_action = "upstream_github_security_advisory"

        # 4. Non-prod OSS repo exclusion on enterprise prod-infra disclosure programs
        requires_prod_infra = (
            any(h in handle for h in _OSS_ENTERPRISE_DISCLOSURE_HINTS)
            or "production infrastructure" in policy_low
            or "customer-facing" in policy_low
            or bool(prog.get("requires_prod_infra"))
        )
        if requires_prod_infra and norm_target_repo:
            in_scope_match = any(
                target_slug.endswith(r.rstrip("/").removesuffix(".git").lower().split("github.com/")[-1])
                for r in in_scope_repos
            )
            has_prod_proof = bool((finding or {}).get("verified_prod_deployment")) or bool(
                _PROD_INFRA_PROOF_RX.search(finding_blob)
            )
            if not in_scope_match and not has_prod_proof:
                disq_reasons.append("non_prod_oss_repo_out_of_scope")
                if recommended_action == "proceed":
                    recommended_action = "github_hardening_pr"

        # 5. Local repo deprecation/archival/out-of-scope check when checkout exists on disk
        if repo_path is not None and Path(repo_path).is_dir():
            asset_v = cls.evaluate_asset(
                repo_path,
                prog,
                github_repo=norm_target_repo,
            )
            if asset_v.verdict == "ASSET_DEPRECATED_OR_ARCHIVED":
                disq_reasons.append("deprecated_or_archived_asset")
                if recommended_action == "proceed":
                    recommended_action = "skip_pre_scan"
            elif asset_v.verdict == "ASSET_OUT_OF_SCOPE" and in_scope_repos:
                disq_reasons.append("asset_not_in_declared_scope")
                if recommended_action == "proceed":
                    recommended_action = "skip_pre_scan"
            elif asset_v.verdict == "ASSET_BUNDLED_GEM_OUT_OF_SCOPE":
                if not any(r.startswith("bundled_gem_stdlib_out_of_scope") for r in disq_reasons):
                    disq_reasons.append("bundled_gem_stdlib_out_of_scope")
                recommended_action = "upstream_github_security_advisory"
        elif in_scope_repos and norm_target_repo:
            # Explicit in-scope repo list check even without local directory
            matched_repo = any(
                target_slug == r.rstrip("/").removesuffix(".git").lower().split("github.com/")[-1]
                or target_slug.endswith("/" + r.rstrip("/").removesuffix(".git").lower().split("github.com/")[-1])
                or (
                    r.rstrip("/").lower().endswith("/*")
                    and target_slug.startswith(
                        r.rstrip("/").lower().split("github.com/")[-1][:-1]
                    )
                )
                for r in in_scope_repos
            )
            if not matched_repo and not _DEMO_QUICKSTART_SLUG_RX.search(target_slug):
                disq_reasons.append("asset_not_in_declared_scope")
                if recommended_action == "proceed":
                    recommended_action = "skip_pre_scan"

        achievable = len(disq_reasons) == 0
        reason = "qualified" if achievable else disq_reasons[0]
        return {
            "achievable": achievable,
            "eligible": achievable,
            "disqualified": not achievable,
            "reason": reason,
            "disqualification_reasons": disq_reasons,
            "required_evidence_tier": required_tier,
            "achievable_evidence_tier": achievable_tier,
            "target_category": "kernel_oem_hardware" if required_tier >= 4 else "runtime_or_source",
            "recommended_action": recommended_action,
            "local_capabilities": caps,
        }


__all__ = [
    "AssetScopeGate",
    "AssetScopeVerdict",
    "RUBY_BUNDLED_GEMS",
    "normalize_local_capabilities",
]
