#!/opt/homebrew/bin/python3
from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

def _workspace_root() -> Path:
    configured = os.getenv("VULNPILOT_WORKSPACE") or os.getenv("OPENCLAW_WORKSPACE")
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[1]


WORKSPACE = _workspace_root()
OPENCLAW_CONFIG = Path.home() / ".openclaw" / "openclaw.json"
STATE_DIR = WORKSPACE / "state" / "notion_vuln_sync"
STATE_FILE = STATE_DIR / "index.json"
LOCK_FILE = STATE_DIR / ".lock"
VULN_PIPELINE_STATE_FILE = WORKSPACE / "state" / "vuln_pipeline" / "state.json"
VULN_PIPELINE_CONFIG_FILE = WORKSPACE / "state" / "vuln_pipeline" / "config.json"
MAIL_TODO_PATH = WORKSPACE / "memory" / "MAIL_TODO.md"

DEFAULT_DATABASE_URL = os.getenv("VULNPILOT_NOTION_DATABASE_URL", "")
DEFAULT_DATA_SOURCE_ID = os.getenv("VULNPILOT_NOTION_DATA_SOURCE_ID", "")
NOTION_VERSION = "2025-09-03"
SYNC_VERSION = 11
REQUEST_DELAY_SECONDS = 0.34
REQUEST_TIMEOUT_SECONDS = 60
REQUEST_MAX_ATTEMPTS = 3
REQUEST_RETRY_BASE_SECONDS = 2
TEXT_CHUNK = 1800
CODE_CONTEXT_BEFORE = 3
CODE_CONTEXT_AFTER = 6
MAX_CODE_EXCERPTS = 6
MAX_EVIDENCE_EXCERPTS = 4
MAX_PARENT_EVIDENCE_EXCERPTS = 2
MAX_PARENT_CODE_EXCERPTS = 2
MAX_EVIDENCE_LINES = 24
MAX_EVIDENCE_CHARS = 1800

MAIL_TODO_DEFAULT = """# 邮件长期待办

用于沉淀“由邮件驱动、需要跨天持续跟进”的事项。

## 活跃待办

- 暂无

## 已完成 / 已关闭

- 暂无
"""

VULN_KEYWORDS = (
    "漏洞",
    "vulnerability",
    "security advisory",
    "security report",
    "responsible disclosure",
    "cve-",
    "cnnvd",
    "cnvd-",
    "0day",
    "rce",
    "remote code execution",
    "xss",
    "csrf",
    "sqli",
    "sql injection",
    "ssrf",
    "idor",
    "权限",
    "越权",
    "提权",
    "枚举",
    "信息泄露",
    "源码泄露",
    "任意文件",
    "文件读取",
    "文件上传",
    "command injection",
    "认证绕过",
    "auth bypass",
)

TAG_RULES: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("csrf",), "CSRF"),
    (("用户枚举", "user enumeration"), "用户枚举"),
    (("越权", "idor", "权限未校验", "垂直越权", "水平越权"), "越权"),
    (("源码泄露", "source code"), "源码泄露"),
    (("信息泄露",), "信息泄露"),
    (("未鉴权", "unauth", "unauthorized"), "未鉴权"),
    (("xss",), "XSS"),
    (("sql injection", "sqli", "sql注入"), "SQL注入"),
    (("ssrf",), "SSRF"),
    (("rce", "remote code execution", "命令执行", "command injection"), "RCE"),
    (("文件读取", "arbitrary file read", "lfi"), "文件读取"),
    (("文件上传", "upload"), "文件上传"),
    (("认证绕过", "auth bypass", "authentication bypass"), "认证绕过"),
)

NOTION_CODE_LANG_ALIASES = {
    "": "plain text",
    "text": "plain text",
    "plaintext": "plain text",
    "plain": "plain text",
    "txt": "plain text",
    "console": "plain text",
    "terminal": "plain text",
    "http": "plain text",
    "https": "plain text",
    "graphql": "plain text",
    "gql": "plain text",
    "curl": "plain text",
    "ws": "plain text",
    "wss": "plain text",
    "shell": "bash",
    "zsh": "bash",
    "sh": "bash",
    "node": "javascript",
    "js": "javascript",
    "jsx": "javascript",
    "ts": "typescript",
    "tsx": "typescript",
    "py": "python",
    "rb": "ruby",
    "kt": "kotlin",
    "yml": "yaml",
    "md": "markdown",
}

NOTION_SUPPORTED_CODE_LANGUAGES = {
    "abap",
    "agda",
    "arduino",
    "assembly",
    "bash",
    "basic",
    "bnf",
    "c",
    "c#",
    "c++",
    "clojure",
    "coffeescript",
    "coq",
    "css",
    "dart",
    "dhall",
    "diff",
    "docker",
    "ebnf",
    "elixir",
    "elm",
    "erlang",
    "f#",
    "flow",
    "fortran",
    "gherkin",
    "glsl",
    "go",
    "graphql",
    "groovy",
    "haskell",
    "html",
    "idris",
    "java",
    "java/c/c++/c#",
    "javascript",
    "json",
    "julia",
    "kotlin",
    "latex",
    "less",
    "lisp",
    "livescript",
    "llvm ir",
    "lua",
    "makefile",
    "markdown",
    "markup",
    "matlab",
    "mermaid",
    "nix",
    "notion formula",
    "objective-c",
    "ocaml",
    "pascal",
    "perl",
    "php",
    "plain text",
    "powershell",
    "prolog",
    "protobuf",
    "purescript",
    "python",
    "r",
    "racket",
    "reason",
    "ruby",
    "rust",
    "sass",
    "scala",
    "scheme",
    "scss",
    "shell",
    "sql",
    "swift",
    "toml",
    "typescript",
    "vb.net",
    "verilog",
    "vhdl",
    "visual basic",
    "webassembly",
    "xml",
    "yaml",
}


class SyncError(RuntimeError):
    pass


class NotionError(SyncError):
    pass


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def ensure_state_dir() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)


class StateLock:
    def __enter__(self) -> None:
        ensure_state_dir()
        self._handle = LOCK_FILE.open("a+", encoding="utf-8")
        fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX)
        return None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
        self._handle.close()


def load_state() -> Dict[str, Any]:
    ensure_state_dir()
    if not STATE_FILE.exists():
        return {"version": 1, "records": {}, "updated_at": now_iso()}
    return json.loads(STATE_FILE.read_text(encoding="utf-8"))


def save_state(state: Dict[str, Any]) -> None:
    ensure_state_dir()
    state["updated_at"] = now_iso()
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(STATE_FILE)


def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def strip_markdown_link_target(text: str) -> str:
    value = text or ""
    match = re.search(r"\[[^\]]+\]\(([^)]+)\)", value)
    if match:
        return match.group(1).strip()
    return value


def normalize_match_text(text: str) -> str:
    lowered = normalize_text(text).lower()
    return re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "", lowered)


def trim_text(text: str, limit: int) -> str:
    value = text or ""
    return value if len(value) <= limit else value[: limit - 3] + "..."


def extract_first_json_object(text: str) -> str:
    value = (text or "").strip()
    if not value:
        return ""
    fenced = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", value, re.I)
    if fenced:
        return fenced.group(1).strip()
    start = value.find("{")
    if start < 0:
        return ""
    depth = 0
    in_string = False
    escape = False
    for idx in range(start, len(value)):
        ch = value[idx]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
            continue
        if ch == "{":
            depth += 1
            continue
        if ch == "}":
            depth -= 1
            if depth == 0:
                return value[start : idx + 1].strip()
    return ""


def is_probably_transient_request_error(exc: Exception) -> bool:
    if isinstance(exc, http.client.IncompleteRead):
        return True
    text = normalize_text(str(exc)).lower()
    markers = (
        "incomplete read",
        "incompleteread",
        "ssl",
        "tls",
        "unexpected eof while reading",
        "eof occurred in violation of protocol",
        "timed out",
        "timeout",
        "tempor",
        "try again",
        "connection reset",
        "connection aborted",
        "connection refused",
        "connection closed",
        "network is unreachable",
        "service unavailable",
        "bad gateway",
        "gateway timeout",
        "too many requests",
        "cloudflare",
        "cf-error",
        "cf-wrapper",
        "window._cf_translation",
        "</html>",
        "<!doctype html",
        "429",
        "500",
        "502",
        "503",
        "504",
    )
    return any(marker in text for marker in markers)


def is_cloudflare_block_text(value: object) -> bool:
    text = normalize_text(str(value)).lower()
    markers = (
        "cloudflare",
        "cf-error",
        "cf-wrapper",
        "window._cf_translation",
        "cf-ray",
        "</html>",
        "<!doctype html",
    )
    return any(marker in text for marker in markers)


def is_cloudflare_block_error(exc: Exception) -> bool:
    return is_cloudflare_block_text(exc)


def repo_slug(repo: str) -> str:
    value = normalize_text(repo).rstrip("/")
    if not value:
        return ""
    slug = value.rsplit("/", 1)[-1]
    return slug[:-4] if slug.endswith(".git") else slug


def emoji_icon(emoji: str) -> Dict[str, str]:
    return {"type": "emoji", "emoji": emoji}


def same_icon(actual: Optional[Dict[str, Any]], expected: Optional[Dict[str, Any]]) -> bool:
    if not actual and not expected:
        return True
    return (actual or {}).get("type") == (expected or {}).get("type") and (actual or {}).get("emoji") == (
        expected or {}
    ).get("emoji")


def normalize_key(text: str) -> str:
    cleaned = normalize_text(text).lower()
    cleaned = re.sub(r"^(re|fw|fwd)\s*[:：]\s*", "", cleaned)
    cleaned = re.sub(r"[^\w\u4e00-\u9fff-]+", "-", cleaned)
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-")
    return cleaned or "untitled-vuln"


def sha1_text(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()


def unique_list(values: Iterable[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for value in values:
        item = normalize_text(value)
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def clean_report_title(text: str) -> str:
    value = normalize_text(text)
    value = re.sub(r"^VULN-\d+\s*[:：-]?\s*", "", value, flags=re.I)
    return value[:120] or "漏洞记录"


def infer_repo_hint(*parts: str) -> str:
    body = "\n".join(part for part in parts if part)
    patterns = [
        r"/targets/(?P<owner>[A-Za-z0-9_.-]+)__(?P<repo>[A-Za-z0-9_.-]+)",
        r"\[(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)\]",
        r"\b(?P<owner>strapi|jenkinsci|grafana|keycloak|apache|redis|elastic)/(?P<repo>[A-Za-z0-9_.-]+)\b",
    ]
    for pattern in patterns:
        match = re.search(pattern, body, re.I)
        if match:
            owner = normalize_text(match.group("owner")).strip().lower()
            repo = normalize_text(match.group("repo")).strip().lower()
            if owner and repo:
                return f"{owner}/{repo}"
    lowered = body.lower()
    keyword_map = {
        "strapi": "strapi/strapi",
        "jenkinsci": "jenkinsci/jenkins",
        "jenkins": "jenkinsci/jenkins",
        "grafana": "grafana/grafana",
        "keycloak": "keycloak/keycloak",
    }
    for needle, repo in keyword_map.items():
        if needle in lowered:
            return repo
    return ""


def framework_label(repo: str, title: str = "", text: str = "") -> str:
    effective_repo = normalize_text(repo) or infer_repo_hint(title, text)
    slug = repo_slug(effective_repo)
    if slug:
        parts = [part for part in re.split(r"[-_]+", slug) if part]
        return " ".join(part[:1].upper() + part[1:] for part in parts) or slug
    body = f"{title}\n{text}".lower()
    return "目标框架"


def parse_severity_label(text: str) -> Optional[str]:
    body = text.lower()
    if re.search(r"风险等级[:：]\s*(critical|严重|致命|high|高危)", text, re.I):
        return "高危"
    if re.search(r"风险等级[:：]\s*(medium|moderate|中危)", text, re.I):
        return "中危"
    if re.search(r"风险等级[:：]\s*(low|低危)", text, re.I):
        return "低危"
    if any(x in body for x in ("critical", "致命", "严重", "remote code execution", "\nrce", " rce")):
        return "高危"
    if any(x in body for x in ("high", "高危")):
        return "高危"
    if any(x in body for x in ("medium", "moderate", "中危")):
        return "中危"
    if any(x in body for x in ("low", "低危")):
        return "低危"
    return None


def parse_cve(text: str) -> Optional[str]:
    m = re.search(r"\bCVE-\d{4}-\d{4,}\b", text, re.I)
    return m.group(0).upper() if m else None


def load_json_text(raw: str, error_message: str) -> Dict[str, Any]:
    value = (raw or "").strip()
    if not value:
        raise SyncError(error_message)
    candidates = [value]
    extracted = extract_first_json_object(value)
    if extracted and extracted != value:
        candidates.append(extracted)
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    raise SyncError(f"{error_message}: {value[:400]}")


def parse_cnnd(text: str) -> Optional[str]:
    for pattern in (r"\bCNNVD-\d{8}-\d+\b", r"\bCNVD-\d{4}-\d+\b", r"\bCNVD-C-\d{4}-\d+\b"):
        m = re.search(pattern, text, re.I)
        if m:
            return m.group(0).upper()
    return None


def is_vulnerability_related(text: str) -> bool:
    lowered = (text or "").lower()
    return any(keyword in lowered for keyword in VULN_KEYWORDS)


def choose_email_title(subject: str, body: str, sender: str) -> str:
    subject = normalize_text(re.sub(r"^(re|fw|fwd)\s*[:：]\s*", "", subject, flags=re.I))
    if subject and len(subject) >= 6:
        return subject[:120]
    for line in body.splitlines():
        line = normalize_text(line)
        if line and is_vulnerability_related(line):
            return line[:120]
    sender = normalize_text(sender)
    if sender:
        return f"{sender} 漏洞邮件"[:120]
    return "漏洞邮件同步"


def load_notion_api_key() -> str:
    cfg = json.loads(OPENCLAW_CONFIG.read_text(encoding="utf-8"))
    return (
        cfg.get("skills", {}).get("entries", {}).get("notion", {}).get("apiKey", "")
        or cfg.get("skills", {}).get("entries", {}).get("sec-notion-sec-findings", {}).get("apiKey", "")
    )


def first_heading(text: str) -> str:
    for line in text.splitlines():
        if line.strip().startswith("# "):
            return clean_report_title(line.strip()[2:])
    return ""


def parse_sections(text: str) -> Tuple[str, List[Tuple[str, str]]]:
    preamble: List[str] = []
    sections: List[Tuple[str, str]] = []
    current_name: Optional[str] = None
    current_lines: List[str] = []
    for line in text.splitlines():
        if line.startswith("## "):
            if current_name is None:
                preamble = current_lines[:]
            else:
                sections.append((current_name, "\n".join(current_lines).strip()))
            current_name = line[3:].strip()
            current_lines = []
            continue
        current_lines.append(line)
    if current_name is None:
        preamble = current_lines[:]
    else:
        sections.append((current_name, "\n".join(current_lines).strip()))
    return "\n".join(preamble).strip(), sections


def heading_matches(heading: str, keys: Iterable[str]) -> bool:
    normalized = re.sub(r"\s+", "", heading).lower()
    for key in keys:
        probe = re.sub(r"\s+", "", key).lower()
        if probe and (normalized == probe or normalized.startswith(probe) or probe in normalized):
            return True
    return False


def collect_sections(sections: List[Tuple[str, str]], *keys: str) -> List[str]:
    return [body for heading, body in sections if heading_matches(heading, keys) and normalize_text(body)]


def parse_meta(preamble: str) -> Dict[str, str]:
    meta: Dict[str, str] = {}
    for line in preamble.splitlines():
        m = re.match(r"^\s*-\s*(?:\*\*)?([^:*：]+?)(?:\*\*)?\s*[:：]\s*(.+?)\s*$", line)
        if not m:
            continue
        meta[normalize_text(m.group(1))] = normalize_text(m.group(2))
    return meta


def infer_tag(text: str) -> Optional[str]:
    lowered = (text or "").lower()
    for needles, tag in TAG_RULES:
        if any(needle.lower() in lowered for needle in needles):
            return tag
    return None


def infer_repo_dir(repo: str, repo_dir_value: str = "") -> Optional[Path]:
    candidates: List[Path] = []
    if repo_dir_value:
        candidates.append(Path(repo_dir_value).expanduser())

    slug = repo_slug(repo)
    repo_key = normalize_text(repo).replace("/", "__")
    if repo_key:
        candidates.append(WORKSPACE / "targets" / repo_key)
    if slug:
        candidates.extend(
            [
                WORKSPACE / "targets" / slug,
                WORKSPACE / slug,
                Path.home() / slug,
            ]
        )

    seen: set[str] = set()
    for candidate in candidates:
        key = str(candidate)
        if key in seen:
            continue
        seen.add(key)
        if candidate.exists():
            return candidate.resolve()
    return None


def sanitize_machine_local_text(text: str) -> str:
    value = text or ""
    value = re.sub(r"\x1b\[[0-9;]*m", "", value)
    value = re.sub(r"\bhttps?://(?:127\.0\.0\.1|localhost)(?::\d+)?", "https://<target>", value)
    value = re.sub(r"\bwss?://(?:127\.0\.0\.1|localhost)(?::\d+)?", "wss://<target>", value)
    value = re.sub(r"\b(?:127\.0\.0\.1|localhost)(?::\d+)?\b", "<target>", value)
    value = re.sub(r"`?VULN-\d+[^`\s]*\.md`?", "漏洞报告", value)
    def _rewrite_local_path(match: re.Match[str]) -> str:
        raw = match.group(0)
        quoted = raw.startswith("`") and raw.endswith("`")
        cleaned = raw.strip("`")
        path = Path(cleaned)
        if "evidence" in path.parts:
            idx = path.parts.index("evidence")
            replacement = "/".join(path.parts[idx:])
        else:
            replacement = path.name or cleaned
        return f"`{replacement}`" if quoted else replacement

    value = re.sub(
        r"`?/(?:Users|home|private|var|opt|etc|tmp|Applications)[^`\s]*`?",
        _rewrite_local_path,
        value,
        flags=re.I,
    )
    lines: List[str] = []
    for raw_line in value.splitlines():
        line = raw_line
        if re.search(r"参考证据文件|证据文件索引|本地仓库：|漏洞文件：", line):
            continue
        lines.append(line)
    return "\n".join(lines).strip()


def extract_route_candidates(text: str) -> List[str]:
    candidates: List[str] = []

    for match in re.finditer(r"\b(?:https?|wss?)://[^\s`\"'<>]+", text or ""):
        raw = match.group(0).rstrip(").,")
        try:
            parsed = urllib.parse.urlsplit(raw)
        except ValueError:
            continue
        if parsed.path:
            candidates.append(parsed.path)
        elif raw.lower().startswith(("ws://", "wss://")):
            candidates.append("WS")

    for match in re.finditer(r"(?<![A-Za-z0-9_])/(?:[_A-Za-z0-9{}:.-]+(?:/[_A-Za-z0-9{}:.-]+)*)", text or ""):
        raw = match.group(0).rstrip(").,")
        if raw.startswith("//"):
            continue
        if match.start() >= 2 and text[match.start() - 2 : match.start()] == ":/":
            continue
        candidates.append(raw)

    return candidates


def canonical_surface(text: str) -> str:
    body = sanitize_machine_local_text(text or "")
    if "/_console" in body:
        return "/_console/*"
    lowered = body.lower()
    if ("websocket" in lowered or "ws://" in lowered or "wss://" in lowered) and "stream" in lowered:
        return "WebSocket 流订阅"

    counts: Dict[str, int] = {}
    for route in extract_route_candidates(body):
        if route == "WS":
            key = "WebSocket"
        else:
            parts = [part for part in route.split("/") if part]
            if not parts:
                continue
            if parts[0].startswith("_"):
                key = f"/{parts[0]}/*"
            elif len(parts) >= 2:
                key = f"/{parts[0]}/{parts[1]}"
            else:
                key = f"/{parts[0]}"
        counts[key] = counts.get(key, 0) + 1

    if not counts:
        return "相关接口"
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def canonical_vuln_key(repo: str, title: str, text: str) -> str:
    framework = normalize_key(repo_slug(repo) or framework_label(repo, title, text))
    surface = canonical_surface(f"{title}\n{text}")
    lowered = f"{title}\n{text}".lower()

    if surface == "/_console/*":
        family = "unauth-control-plane"
    elif surface == "WebSocket 流订阅":
        family = "unauth-stream-subscription"
    elif "源码泄露" in lowered:
        family = "source-disclosure"
    elif "未鉴权" in title or "missing authentication" in lowered or "无认证" in lowered:
        family = "missing-authentication"
    else:
        family = normalize_key(clean_report_title(title))

    return normalize_key(f"{framework}-{family}-{surface}")


def canonical_vuln_title(repo: str, title: str, text: str) -> str:
    framework = framework_label(repo, title, text)
    surface = canonical_surface(f"{title}\n{text}")
    lowered = f"{title}\n{text}".lower()

    if surface == "/_console/*":
        return f"{framework} 框架 `/_console/*` 控制面未鉴权，可导致任意调用、状态篡改与敏感信息泄露"
    if surface == "WebSocket 流订阅":
        return f"{framework} 框架 WebSocket 流订阅未鉴权，可导致业务数据泄露"
    if "源码泄露" in lowered:
        return f"{framework} 框架存在未授权源码泄露风险"
    return f"{framework} 框架 {clean_report_title(title)}"


def parse_path_line_ref(raw: str) -> Optional[Tuple[str, int, int]]:
    cleaned = raw.strip().strip("`")
    match = re.match(r"^(?P<path>.+?):(?P<line>\d+)(?:-(?P<end>\d+))?(?::\d+)?$", cleaned)
    if not match:
        return None
    start = int(match.group("line"))
    end = int(match.group("end") or start)
    return match.group("path"), start, max(start, end)


def resolve_repo_reference(path_text: str, repo_dir: Optional[Path]) -> Optional[Path]:
    if not repo_dir:
        return None
    candidate = (repo_dir / path_text).resolve()
    if candidate.exists():
        return candidate
    return None


def resolve_report_reference(path_text: str, report_dir: Path) -> Optional[Path]:
    cleaned = strip_markdown_link_target(path_text.strip()).strip().strip("`")
    candidate = Path(cleaned).expanduser()
    if not candidate.is_absolute():
        candidate = (report_dir / cleaned).resolve()
    if candidate.exists():
        return candidate
    return None


def code_language_for_path(path: Path) -> str:
    suffix = path.suffix.lower()
    mapping = {
        ".ts": "typescript",
        ".tsx": "tsx",
        ".js": "javascript",
        ".jsx": "javascript",
        ".py": "python",
        ".sh": "bash",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".json": "json",
        ".sql": "sql",
        ".md": "markdown",
        ".log": "plain text",
        ".txt": "plain text",
        ".java": "java",
        ".kt": "kotlin",
        ".xml": "xml",
    }
    return normalize_notion_code_language(mapping.get(suffix, "plain text"))


def is_code_like_path(path: Path) -> bool:
    return path.suffix.lower() in {
        ".py",
        ".sh",
        ".bash",
        ".zsh",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".go",
        ".java",
        ".kt",
        ".rb",
        ".php",
        ".rs",
        ".c",
        ".cc",
        ".cpp",
        ".h",
        ".hpp",
        ".yaml",
        ".yml",
        ".json",
        ".sql",
        ".xml",
        ".toml",
        ".ini",
        ".cfg",
    }


def normalize_notion_code_language(language: str) -> str:
    raw = normalize_text(language).lower()
    normalized = NOTION_CODE_LANG_ALIASES.get(raw, raw)
    if normalized in NOTION_SUPPORTED_CODE_LANGUAGES:
        return normalized
    return "plain text"


def build_line_numbered_excerpt(path: Path, start_line: int, end_line: Optional[int] = None) -> Optional[str]:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None

    if not lines:
        return None

    end_line = max(start_line, end_line or start_line)
    start = max(1, start_line - CODE_CONTEXT_BEFORE)
    end = min(len(lines), end_line + CODE_CONTEXT_AFTER)
    rendered: List[str] = []
    for current in range(start, end + 1):
        marker = ">" if start_line <= current <= end_line else " "
        rendered.append(f"{marker}{current:>5} | {lines[current - 1]}")
    return sanitize_machine_local_text("\n".join(rendered))


def build_full_file_excerpt(path: Path) -> Optional[str]:
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    raw = raw.rstrip()
    if not raw:
        return None
    if path.suffix.lower() == ".json":
        try:
            raw = json.dumps(json.loads(raw), ensure_ascii=False, indent=2)
        except Exception:
            pass
    return sanitize_machine_local_text(raw)


def parse_root_cause_refs(root_cause_sections: List[str]) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None

    for section in root_cause_sections:
        for raw_line in section.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            candidate = re.sub(r"^[-*]\s+", "", stripped).strip()
            parsed = parse_path_line_ref(candidate)
            if parsed:
                if current:
                    items.append(current)
                path_text, start_line, end_line = parsed
                current = {
                    "path": path_text,
                    "start_line": start_line,
                    "end_line": end_line,
                    "label": candidate.strip("`"),
                    "summary_lines": [],
                }
                continue
            if current and re.match(r"^[-*]\s+", stripped):
                current["summary_lines"].append(re.sub(r"^[-*]\s+", "", stripped))
            elif current and raw_line.startswith(" "):
                current["summary_lines"].append(stripped)

    if current:
        items.append(current)

    normalized: List[Dict[str, Any]] = []
    seen = set()
    for item in items:
        key = (item["path"], item["start_line"], item["end_line"])
        if key in seen:
            continue
        seen.add(key)
        item["summary"] = sanitize_machine_local_text(" ".join(item.pop("summary_lines", [])))
        normalized.append(item)
    return normalized


def render_evidence_excerpt(path: Path) -> Optional[str]:
    if is_code_like_path(path):
        return build_full_file_excerpt(path)
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return None

    if not raw:
        return None

    if path.suffix.lower() == ".json":
        try:
            raw = json.dumps(json.loads(raw), ensure_ascii=False, indent=2)
        except Exception:
            pass

    lines = raw.splitlines()
    if len(lines) > MAX_EVIDENCE_LINES:
        raw = "\n".join(lines[:MAX_EVIDENCE_LINES]).rstrip() + "\n..."
    if len(raw) > MAX_EVIDENCE_CHARS:
        raw = raw[:MAX_EVIDENCE_CHARS].rstrip() + "\n..."
    return sanitize_machine_local_text(raw)


def split_text_chunks(text: str) -> List[str]:
    raw = text or ""
    if not raw:
        return []
    parts: List[str] = []
    remain = raw
    while remain:
        if len(remain) <= TEXT_CHUNK:
            parts.append(remain)
            break
        cut = remain.rfind("\n", 0, TEXT_CHUNK)
        if cut < 200:
            cut = remain.rfind(" ", 0, TEXT_CHUNK)
        if cut < 1:
            cut = TEXT_CHUNK
        parts.append(remain[:cut])
        remain = remain[cut:]
    return parts


def text_objects(text: str) -> List[Dict[str, Any]]:
    return [{"type": "text", "text": {"content": chunk}} for chunk in split_text_chunks(text)]


def make_block(kind: str, text: str, **extra: Any) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"rich_text": text_objects(text)}
    payload.update(extra)
    return {"object": "block", "type": kind, kind: payload}


def paragraph(text: str) -> Dict[str, Any]:
    return make_block("paragraph", text)


def heading_2(text: str) -> Dict[str, Any]:
    return make_block("heading_2", text, is_toggleable=False, color="default")


def heading_3(text: str) -> Dict[str, Any]:
    return make_block("heading_3", text, is_toggleable=False, color="default")


def bullet(text: str) -> Dict[str, Any]:
    return make_block("bulleted_list_item", text, color="default")


def numbered(text: str) -> Dict[str, Any]:
    return make_block("numbered_list_item", text, color="default")


def code_block(text: str, language: str = "plain text") -> Dict[str, Any]:
    return make_block("code", text, language=normalize_notion_code_language(language), caption=[])


def code_blocks(text: str, language: str = "plain text") -> List[Dict[str, Any]]:
    rich = text_objects(text)
    normalized_language = normalize_notion_code_language(language)
    if len(rich) <= 100:
        return [
            {
                "object": "block",
                "type": "code",
                "code": {
                    "rich_text": rich,
                    "language": normalized_language,
                    "caption": [],
                },
            }
        ]

    blocks: List[Dict[str, Any]] = []
    for start in range(0, len(rich), 100):
        blocks.append(
            {
                "object": "block",
                "type": "code",
                "code": {
                    "rich_text": rich[start : start + 100],
                    "language": normalized_language,
                    "caption": [],
                },
            }
        )
    return blocks


def normalize_code_block_rich_text(block: Dict[str, Any]) -> List[Dict[str, Any]]:
    if block.get("type") != "code":
        return [block]
    payload = block.get("code", {})
    rich = list(payload.get("rich_text", []) or [])
    if len(rich) <= 100:
        return [block]

    normalized_language = normalize_notion_code_language(payload.get("language", "plain text"))
    caption = list(payload.get("caption", []) or [])
    normalized: List[Dict[str, Any]] = []
    for start in range(0, len(rich), 100):
        normalized.append(
            {
                "object": "block",
                "type": "code",
                "code": {
                    "rich_text": rich[start : start + 100],
                    "language": normalized_language,
                    "caption": caption,
                },
            }
        )
    return normalized


def normalize_append_blocks(blocks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    normalized: List[Dict[str, Any]] = []
    for block in blocks:
        normalized.extend(normalize_code_block_rich_text(block))
    return normalized


def page_spec(icon: Dict[str, Any], blocks: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {"icon": icon, "blocks": blocks}


def markdown_to_blocks(text: str) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []
    paragraph_lines: List[str] = []
    in_code = False
    code_lang = "plain text"
    code_lines: List[str] = []

    def flush_paragraph() -> None:
        nonlocal paragraph_lines
        value = "\n".join(paragraph_lines).strip()
        if value:
            blocks.append(paragraph(value))
        paragraph_lines = []

    def flush_code() -> None:
        nonlocal code_lines
        value = "\n".join(code_lines).rstrip()
        if value:
            blocks.extend(code_blocks(value, code_lang))
        code_lines = []

    for raw_line in (text or "").splitlines():
        line = raw_line.rstrip("\n")
        stripped = line.strip()
        if stripped.startswith("```"):
            if in_code:
                flush_code()
                in_code = False
            else:
                flush_paragraph()
                in_code = True
                code_lang = normalize_notion_code_language(stripped[3:].strip() or "plain text")
            continue
        if in_code:
            code_lines.append(line)
            continue
        if not stripped:
            flush_paragraph()
            continue
        if stripped.startswith("### "):
            flush_paragraph()
            blocks.append(heading_3(stripped[4:].strip()))
            continue
        if stripped.startswith("## "):
            flush_paragraph()
            blocks.append(heading_2(stripped[3:].strip()))
            continue
        if re.match(r"^[-*]\s+", stripped):
            flush_paragraph()
            blocks.append(bullet(re.sub(r"^[-*]\s+", "", stripped)))
            continue
        if re.match(r"^\d+\.\s+", stripped):
            flush_paragraph()
            blocks.append(numbered(re.sub(r"^\d+\.\s+", "", stripped)))
            continue
        paragraph_lines.append(line)

    flush_paragraph()
    if in_code:
        flush_code()
    return blocks


def listish_lines(text: str) -> List[str]:
    items: List[str] = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("```"):
            continue
        stripped = re.sub(r"^[-*]\s+", "", stripped)
        stripped = re.sub(r"^\d+\.\s+", "", stripped)
        items.append(stripped.strip("`"))
    return unique_list(items)


def add_named_section(blocks: List[Dict[str, Any]], title: str, contents: List[str]) -> None:
    merged = "\n\n".join([part for part in contents if normalize_text(part)])
    if not normalize_text(merged):
        return
    blocks.append(heading_2(title))
    blocks.extend(markdown_to_blocks(merged))


def build_validation_summary(meta: Dict[str, str]) -> List[Dict[str, Any]]:
    summary = [sanitize_machine_local_text(f"验证状态：{meta.get('验证状态', '已验证')}")]
    if meta.get("验证日期"):
        summary.append(f"验证日期：{meta['验证日期']}")
    if meta.get("验证环境"):
        summary.append("验证环境：本地实验环境")
    return [bullet(item) for item in unique_list(summary)]


def evidence_block_label(path: Path) -> str:
    name = path.name
    lowered = name.lower()
    if is_code_like_path(path):
        if lowered.startswith("poc_") or lowered.startswith("poc-") or "poc" in lowered:
            return f"PoC 代码（{name}）"
        return f"代码文件（{name}）"
    if "run" in lowered or "output" in lowered or lowered.endswith(".out.txt") or "result" in lowered:
        return f"运行结果（{name}）"
    if "header" in lowered:
        return f"响应头（{name}）"
    if "body" in lowered:
        return f"响应体（{name}）"
    if path.suffix.lower() in {".yaml", ".yml", ".toml", ".ini", ".cfg"}:
        return f"配置文件（{name}）"
    if path.suffix.lower() == ".json":
        return f"JSON 结果（{name}）"
    if path.suffix.lower() in {".txt", ".log"}:
        return f"文本证据（{name}）"
    return f"证据文件（{name}）"


def build_evidence_excerpt_blocks(
    report_dir: Path,
    evidence_refs: List[str],
    *,
    heading: str = "关键证据摘录",
    max_items: int = MAX_EVIDENCE_EXCERPTS,
    include_code: bool = True,
) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []
    count = 0
    for ref in evidence_refs:
        path = resolve_report_reference(ref, report_dir)
        if not path:
            continue
        if not include_code and is_code_like_path(path):
            continue
        excerpt = render_evidence_excerpt(path)
        if not excerpt:
            continue
        if count == 0:
            blocks.append(heading_2(heading))
        blocks.append(heading_3(evidence_block_label(path)))
        blocks.extend(code_blocks(excerpt, code_language_for_path(path)))
        count += 1
        if count >= max_items:
            break
    return blocks


def build_code_excerpt_blocks(
    code_refs: List[Dict[str, Any]],
    repo_dir: Optional[Path],
    *,
    heading: str = "关键代码片段",
    max_items: int = MAX_CODE_EXCERPTS,
) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []
    if not repo_dir:
        return blocks

    count = 0
    for item in code_refs:
        rel_path = item.get("path", "")
        start_line = int(item.get("start_line", 0) or 0)
        end_line = int(item.get("end_line", start_line) or start_line)
        if not rel_path or start_line <= 0:
            continue
        path = resolve_repo_reference(rel_path, repo_dir)
        if not path:
            continue
        excerpt = build_full_file_excerpt(path) if is_code_like_path(path) else build_line_numbered_excerpt(path, start_line, end_line)
        if not excerpt:
            continue
        if count == 0:
            blocks.append(heading_2(heading))
        label = item.get("label") or f"{rel_path}:{start_line}-{end_line}"
        blocks.append(heading_3(str(label)))
        summary = normalize_text(str(item.get("summary", "") or ""))
        if summary:
            blocks.append(paragraph(summary))
        blocks.extend(code_blocks(excerpt, code_language_for_path(path)))
        count += 1
        if count >= max_items:
            break

    return blocks


def block_plain_text(block: Dict[str, Any]) -> str:
    kind = block.get("type", "")
    payload = block.get(kind, {})
    rich = payload.get("rich_text", [])
    parts = []
    for item in rich:
        text = item.get("plain_text")
        if not text:
            text = item.get("text", {}).get("content", "")
        if text:
            parts.append(text)
    if kind == "code" and payload.get("language"):
        parts.append(f"[{payload['language']}]")
    return "\n".join(parts).strip()


def fingerprint_blocks(blocks: List[Dict[str, Any]]) -> str:
    text = "\n".join(part for part in (block_plain_text(block) for block in blocks) if part)
    return sha1_text(text) if text else ""


def record_quality_score(record: Dict[str, Any]) -> int:
    severity_bonus = {"高危": 30, "中危": 20, "低危": 10}.get(record.get("severity", ""), 0)
    block_count = len(record.get("parent_blocks", [])) + sum(
        len(spec.get("blocks", [])) for spec in record.get("child_pages", {}).values()
    )
    return severity_bonus + block_count


def validate_record_structure(record: Dict[str, Any]) -> None:
    issues: List[str] = []

    if not record.get("icon"):
        issues.append("缺少父页面图标")

    child_pages = record.get("child_pages", {})
    titles = list(child_pages.keys())
    if len(set(titles)) != len(titles):
        issues.append("子页面标题重复")

    seen_fingerprints: Dict[str, str] = {}
    for title, spec in child_pages.items():
        blocks = spec.get("blocks", [])
        if not spec.get("icon"):
            issues.append(f"{title} 缺少图标")
        if not blocks:
            issues.append(f"{title} 为空")
            continue
        fp = fingerprint_blocks(blocks)
        if not fp:
            issues.append(f"{title} 缺少可读内容")
            continue
        if fp in seen_fingerprints:
            issues.append(f"子页面内容重复：{seen_fingerprints[fp]} / {title}")
        else:
            seen_fingerprints[fp] = title

    if issues:
        raise SyncError("同步内容结构校验失败：" + "; ".join(issues))


def sibling_proof_result_file(vuln_file: Path) -> Path:
    return vuln_file.with_name(vuln_file.stem + ".proof.result.json")


def load_proof_result(vuln_file: Path, required: bool = False) -> Dict[str, Any]:
    path = sibling_proof_result_file(vuln_file)
    if not path.exists():
        if required:
            raise SyncError(f"缺少 proof.result.json: {path.name}")
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        if required:
            raise SyncError(f"proof.result.json 非法 JSON: {path.name}") from exc
        return {}
    if not data.get("passed"):
        if required:
            raise SyncError(f"漏洞未通过程序化复验: {vuln_file.name}")
        return {}
    return data


def build_proof_command_blocks(proof_result: Dict[str, Any]) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []
    if not proof_result:
        return blocks
    commands = proof_result.get("commands", []) or []
    for idx, command in enumerate(commands, start=1):
        shell = normalize_text(command.get("shell", ""))
        output = normalize_text(command.get("combined_output_excerpt", ""))
        if not shell:
            continue
        blocks.append(heading_2(f"PoC {idx}"))
        blocks.extend(code_blocks(shell, "bash"))
        if output:
            blocks.append(heading_2(f"运行结果 {idx}"))
            blocks.extend(
                code_blocks(
                    sanitize_machine_local_text(command.get("combined_output_excerpt", "")),
                    "plain text",
                )
            )
    return blocks


def build_proof_impact_blocks(proof_result: Dict[str, Any]) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []
    if not proof_result:
        return blocks
    summary = sanitize_machine_local_text(proof_result.get("summary", "") or "")
    if summary:
        blocks.append(heading_2("影响确认结果"))
        blocks.append(paragraph(summary))
    evidence_refs = [item.get("ref", "") for item in proof_result.get("evidence_files", []) if item.get("ref")]
    return blocks + build_evidence_excerpt_blocks(
        Path(proof_result.get("vuln_file", "")).resolve().parent.parent,
        evidence_refs,
        heading="结果证据摘录",
        include_code=False,
    )


def load_vendor_acceptance_entry(vuln_file: Path) -> Dict[str, Any]:
    try:
        vuln_path = vuln_file.expanduser().resolve()
    except OSError:
        return {}
    report_dir = vuln_path.parent.parent
    run_dir = WORKSPACE / "state" / "vuln_pipeline" / "runs" / report_dir.name
    summary_path = run_dir / "vendor_acceptance_summary.json"
    if not summary_path.is_file():
        return {}
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    results = summary.get("results", [])
    if not isinstance(results, list):
        return {}
    vuln_id = vuln_path.stem
    for item in results:
        if not isinstance(item, dict):
            continue
        if str(item.get("vuln_id", "")).strip() == vuln_id:
            return item
    return {}


def build_vendor_acceptance_blocks(vendor_acceptance: Dict[str, Any]) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = [heading_2("厂商接受概率评估")]
    if not vendor_acceptance:
        blocks.append(paragraph("未评估（历史漏洞或当时流水线尚未产出厂商接受概率结果）。"))
        return blocks
    probability = vendor_acceptance.get("acceptance_probability")
    disposition = normalize_text(vendor_acceptance.get("disposition"))
    primary_reason = normalize_text(vendor_acceptance.get("primary_reason"))
    vendor_view_basis = sanitize_machine_local_text(vendor_acceptance.get("vendor_view_basis", "") or "")
    rationale = sanitize_machine_local_text(vendor_acceptance.get("rationale", "") or "")
    if isinstance(probability, (int, float)):
        blocks.append(bullet(f"厂商接受概率：{float(probability):.2f}"))
    else:
        blocks.append(bullet("厂商接受概率：未提供"))
    if disposition:
        blocks.append(bullet(f"流水线结论：{disposition}"))
    if primary_reason:
        blocks.append(bullet(f"主要原因：{primary_reason}"))
    if vendor_view_basis:
        blocks.append(heading_3("厂商视角依据"))
        blocks.extend(markdown_to_blocks(vendor_view_basis))
    if rationale:
        blocks.append(heading_3("评估说明"))
        blocks.extend(markdown_to_blocks(rationale))
    external_sources = vendor_acceptance.get("external_sources", [])
    if isinstance(external_sources, list) and external_sources:
        blocks.append(heading_3("外部依据"))
        for source in external_sources[:6]:
            if not isinstance(source, dict):
                continue
            title = normalize_text(source.get("title")) or "未命名来源"
            url = normalize_text(source.get("url"))
            note = normalize_text(source.get("note"))
            line = title if not url else f"{title} | {url}"
            blocks.append(bullet(line))
            if note:
                blocks.append(paragraph(note))
    return blocks


def build_pipeline_record(vuln_file: Path, repo: str, repo_dir_value: str = "") -> Dict[str, Any]:
    text = vuln_file.read_text(encoding="utf-8", errors="ignore")
    report_dir = vuln_file.parent.parent
    effective_repo = normalize_text(repo) or infer_repo_hint(str(vuln_file), str(report_dir), text)
    repo_dir = infer_repo_dir(effective_repo, repo_dir_value)
    proof_result = load_proof_result(vuln_file, required=False)
    raw_title = first_heading(text) or clean_report_title(vuln_file.stem)
    title = canonical_vuln_title(effective_repo, raw_title, text)
    framework = framework_label(effective_repo, raw_title, text)
    surface = canonical_surface(f"{raw_title}\n{text}")
    preamble, sections = parse_sections(text)
    meta = parse_meta(preamble)
    severity = parse_severity_label("\n".join([meta.get("风险等级", ""), text])) or "中危"
    tag = infer_tag(f"{title}\n{text}")
    vendor_acceptance = load_vendor_acceptance_entry(vuln_file)

    principle = collect_sections(sections, "漏洞描述", "根因")
    impact = collect_sections(sections, "影响范围", "影响与危害", "Impact")
    exact_sections = collect_sections(sections, "精确文件路径 + 行号", "精确路径+行号")
    evidence_sections = collect_sections(sections, "证据", "证据文件索引")
    fix = collect_sections(sections, "修复建议")
    root_cause_sections = collect_sections(sections, "根因", "根因定位")

    exact_refs = unique_list(listish_lines("\n\n".join(exact_sections)))
    evidence_refs = unique_list(listish_lines("\n\n".join(evidence_sections)))
    code_refs = parse_root_cause_refs(root_cause_sections)
    for ref in exact_refs:
        parsed = parse_path_line_ref(ref)
        if not parsed:
            continue
        path_text, start_line, end_line = parsed
        code_refs.append(
            {
                "path": path_text,
                "start_line": start_line,
                "end_line": end_line,
                "label": ref,
                "summary": "",
            }
        )

    parent_blocks: List[Dict[str, Any]] = []
    principle_text = sanitize_machine_local_text("\n\n".join(principle) or preamble or text[:900])
    if normalize_text(principle_text):
        parent_blocks.append(heading_2("漏洞原理"))
        parent_blocks.extend(markdown_to_blocks(principle_text))

    impact_text = sanitize_machine_local_text(
        "\n\n".join(impact)
        or "\n\n".join(
            collect_sections(sections, "复现结果", "已验证现象", "预期与实际输出", "预期结果 vs 实际结果")
        )
    )
    if normalize_text(impact_text):
        parent_blocks.append(heading_2("影响与危害"))
        parent_blocks.extend(markdown_to_blocks(impact_text))
    parent_blocks.extend(build_vendor_acceptance_blocks(vendor_acceptance))
    add_named_section(parent_blocks, "修复建议", [sanitize_machine_local_text(item) for item in fix])

    repro_blocks: List[Dict[str, Any]] = []
    add_named_section(
        repro_blocks,
        "PoC（代码 / 命令）",
        [sanitize_machine_local_text(item) for item in collect_sections(sections, "复现命令 / 代码", "复现命令", "可复现命令", "概念验证代码")],
    )
    add_named_section(
        repro_blocks,
        "复现步骤",
        [sanitize_machine_local_text(item) for item in collect_sections(sections, "复现步骤")],
    )
    add_named_section(
        repro_blocks,
        "附加验证",
        [sanitize_machine_local_text(item) for item in collect_sections(sections, "附加验证")],
    )
    add_named_section(
        repro_blocks,
        "运行结果",
        [sanitize_machine_local_text(item) for item in collect_sections(sections, "复现结果", "已验证现象")],
    )
    add_named_section(
        repro_blocks,
        "结果说明",
        [
            sanitize_machine_local_text(item)
            for item in collect_sections(sections, "预期与实际输出", "预期结果 vs 实际结果", "预期与实际")
        ],
    )
    add_named_section(
        repro_blocks,
        "真实运行输出",
        [sanitize_machine_local_text(item) for item in collect_sections(sections, "真实运行输出", "运行输出", "实际运行结果")],
    )
    repro_blocks.extend(build_proof_command_blocks(proof_result))
    repro_blocks.extend(build_evidence_excerpt_blocks(report_dir, evidence_refs, heading="PoC 与运行结果摘录"))

    analysis_blocks: List[Dict[str, Any]] = []
    add_named_section(analysis_blocks, "影响范围", [sanitize_machine_local_text(item) for item in impact])
    add_named_section(analysis_blocks, "修复建议", [sanitize_machine_local_text(item) for item in fix])
    analysis_blocks.extend(build_proof_impact_blocks(proof_result))

    audit_blocks: List[Dict[str, Any]] = []
    add_named_section(
        audit_blocks,
        "根因摘要",
        [sanitize_machine_local_text(item) for item in collect_sections(sections, "根因", "根因定位")],
    )
    audit_blocks.extend(build_code_excerpt_blocks(code_refs, repo_dir))

    record = {
        "source": "pipeline",
        "title": title,
        "key": canonical_vuln_key(repo, raw_title, text),
        "fingerprint": sha1_text(text),
        "category": "WEB",
        "status": "完成",
        "severity": severity,
        "cve": parse_cve(text) or "未发送",
        "cnnd": parse_cnnd(text) or "待提交",
        "tags": unique_list(["0day", tag or "未分类"]),
        "repo": effective_repo,
        "repo_dir": str(repo_dir) if repo_dir else "",
        "artifact": str(vuln_file),
        "proof_result": str(sibling_proof_result_file(vuln_file)) if proof_result else "",
        "vendor_acceptance": vendor_acceptance,
        "preview": normalize_text(sanitize_machine_local_text(text[:600])),
        "icon": emoji_icon({"高危": "🚨", "中危": "⚠️", "低危": "🔎"}.get(severity, "🔎")),
        "parent_blocks": parent_blocks,
        "child_pages": {},
    }
    if repro_blocks:
        record["child_pages"]["复现步骤与结果"] = page_spec(emoji_icon("🧪"), repro_blocks)
    if analysis_blocks:
        record["child_pages"]["影响分析与修复建议"] = page_spec(emoji_icon("🎯"), analysis_blocks)
    if audit_blocks:
        record["child_pages"]["代码审计摘录"] = page_spec(emoji_icon("🧩"), audit_blocks)
    validate_record_structure(record)
    return record


def build_degraded_notion_record(record: Dict[str, Any], reason: str = "") -> Dict[str, Any]:
    degraded = dict(record)
    repo = normalize_text(record.get("repo")) or "未知仓库"
    artifact = normalize_text(record.get("artifact"))
    proof_result = normalize_text(record.get("proof_result"))
    vendor_acceptance = record.get("vendor_acceptance") if isinstance(record.get("vendor_acceptance"), dict) else {}
    acceptance_probability = vendor_acceptance.get("acceptance_probability") if vendor_acceptance else None
    degraded_note = "Notion API 返回 Cloudflare/HTML 拦截页，已启用最小安全同步，避免流水线因富文本/代码块内容被 WAF 误拦截。"
    if reason:
        degraded_note += f" 原始错误摘要：{normalize_text(reason)[:240]}"

    parent_blocks = [
        heading_2("同步降级说明"),
        paragraph(degraded_note),
        heading_2("漏洞摘要"),
        bullet(f"仓库：{repo}"),
        bullet(f"标题：{normalize_text(record.get('title'))}"),
        bullet(f"严重性：{normalize_text(record.get('severity')) or '未标注'}"),
        bullet(f"状态：{normalize_text(record.get('status')) or '完成'}"),
    ]
    if artifact:
        parent_blocks.append(bullet(f"完整报告产物：{artifact}"))
    if proof_result:
        parent_blocks.append(bullet(f"PoC 验证结果：{proof_result}"))
    if isinstance(acceptance_probability, (int, float)):
        parent_blocks.append(bullet(f"厂商接受概率：{float(acceptance_probability):.2f}"))
    preview = normalize_text(record.get("preview"))
    if preview:
        parent_blocks.extend([heading_2("报告摘录"), paragraph(preview[:900])])

    child_blocks = [
        heading_2("完整内容位置"),
        paragraph("为绕过 Notion/Cloudflare 对长代码块、HTML 片段或 PoC 负载的误拦截，本页面只保留可索引元信息。完整复现步骤、代码审计摘录与运行输出以流水线报告产物为准。"),
    ]
    if artifact:
        child_blocks.append(bullet(f"报告文件：{artifact}"))
    if proof_result:
        child_blocks.append(bullet(f"验证 JSON：{proof_result}"))

    degraded["parent_blocks"] = parent_blocks
    degraded["child_pages"] = {"完整报告索引": page_spec(emoji_icon("📎"), child_blocks)}
    degraded["notion_sync_degraded"] = True
    degraded["notion_sync_degraded_reason"] = "cloudflare_waf_or_html_error"
    validate_record_structure(degraded)
    return degraded


def build_email_record(subject: str, sender: str, body: str) -> Dict[str, Any]:
    combined = "\n".join(x for x in (subject, sender, body) if x)
    title = choose_email_title(subject, body, sender)
    tag = infer_tag(combined)
    sender_text = normalize_text(sender) or "未知"
    subject_text = normalize_text(subject) or "无主题"
    body_text = body.strip() or "该条目来自 Proton 邮件自动同步。"

    parent_blocks = [
        heading_2("漏洞原理"),
        paragraph(body_text[:1200]),
        heading_2("相关信息"),
        bullet(f"发件人：{sender_text}"),
        bullet(f"主题：{subject_text}"),
    ]

    email_source_blocks = [
        heading_2("邮件信息"),
        bullet(f"发件人：{sender_text}"),
        bullet(f"主题：{subject_text}"),
        heading_2("正文摘录"),
        paragraph(body_text[:3000]),
    ]

    record = {
        "source": "email",
        "title": title,
        "key": normalize_key(title),
        "fingerprint": sha1_text(combined),
        "category": "WEB",
        "status": "审核中",
        "severity": parse_severity_label(combined) or "中危",
        "cve": parse_cve(combined) or "待研判",
        "cnnd": parse_cnnd(combined) or "待研判",
        "tags": unique_list(["0day", tag or "未分类"]),
        "preview": normalize_text(body[:600]),
        "sender": sender_text,
        "subject": subject_text,
        "icon": emoji_icon("📨"),
        "parent_blocks": parent_blocks,
        "child_pages": {
            "邮件原文摘录": page_spec(emoji_icon("📨"), email_source_blocks),
        },
    }
    validate_record_structure(record)
    return record


class NotionClient:
    def __init__(self, api_key: str, data_source_id: str) -> None:
        self.api_key = api_key
        self.data_source_id = data_source_id
        self.database_id = ""

    def request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            f"https://api.notion.com/v1{path}",
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Notion-Version": NOTION_VERSION,
                "Content-Type": "application/json",
            },
        )
        for attempt in range(1, REQUEST_MAX_ATTEMPTS + 1):
            try:
                with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
                    raw = resp.read().decode("utf-8")
                time.sleep(REQUEST_DELAY_SECONDS)
                return json.loads(raw or "{}")
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="ignore")
                message = f"Notion API {method} {path} 失败: {exc.code} {body}"
                if attempt < REQUEST_MAX_ATTEMPTS and (
                    exc.code in {408, 409, 429, 500, 502, 503, 504}
                    or is_probably_transient_request_error(exc)
                    or is_probably_transient_request_error(Exception(body))
                ):
                    time.sleep(REQUEST_RETRY_BASE_SECONDS * attempt)
                    continue
                raise NotionError(message) from exc
            except urllib.error.URLError as exc:
                message = str(exc)
                if attempt < REQUEST_MAX_ATTEMPTS and is_probably_transient_request_error(exc):
                    time.sleep(REQUEST_RETRY_BASE_SECONDS * attempt)
                    continue
                raise NotionError(message) from exc
            except http.client.IncompleteRead as exc:
                message = str(exc)
                if attempt < REQUEST_MAX_ATTEMPTS and is_probably_transient_request_error(exc):
                    time.sleep(REQUEST_RETRY_BASE_SECONDS * attempt)
                    continue
                raise NotionError(message) from exc
            except TimeoutError as exc:
                if attempt < REQUEST_MAX_ATTEMPTS:
                    time.sleep(REQUEST_RETRY_BASE_SECONDS * attempt)
                    continue
                raise NotionError(str(exc)) from exc
        raise NotionError(f"Notion API {method} {path} 失败：超过最大重试次数")

    def ensure_database_id(self) -> str:
        if self.database_id:
            return self.database_id
        data = self.request("GET", f"/data_sources/{self.data_source_id}")
        self.database_id = data.get("parent", {}).get("database_id", "") or data.get("database_id", "")
        if not self.database_id:
            raise NotionError("无法从 data source 解析 database_id")
        return self.database_id

    def query_all_pages(self) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        while True:
            payload: Dict[str, Any] = {"page_size": 100}
            if cursor:
                payload["start_cursor"] = cursor
            data = self.request("POST", f"/data_sources/{self.data_source_id}/query", payload)
            items.extend(data.get("results", []))
            if not data.get("has_more"):
                break
            cursor = data.get("next_cursor")
        return items

    def find_page_by_title(self, title: str) -> Optional[Dict[str, Any]]:
        for page in self.query_all_pages():
            current = "".join(x.get("plain_text", "") for x in page.get("properties", {}).get("标题", {}).get("title", []))
            if current == title:
                return page
        return None

    def get_page(self, page_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/pages/{page_id}")

    def create_database_page(self, properties: Dict[str, Any], icon: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"parent": {"database_id": self.ensure_database_id()}, "properties": properties}
        if icon:
            payload["icon"] = icon
        return self.request("POST", "/pages", payload)

    def update_page(
        self, page_id: str, properties: Optional[Dict[str, Any]] = None, icon: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if properties is not None:
            payload["properties"] = properties
        if icon:
            payload["icon"] = icon
        return self.request("PATCH", f"/pages/{page_id}", payload)

    def list_children(self, block_id: str) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        while True:
            suffix = f"/blocks/{block_id}/children?page_size=100"
            if cursor:
                suffix += f"&start_cursor={cursor}"
            data = self.request("GET", suffix)
            items.extend(data.get("results", []))
            if not data.get("has_more"):
                break
            cursor = data.get("next_cursor")
        return items

    def archive_block(self, block_id: str) -> None:
        self.request("PATCH", f"/blocks/{block_id}", {"archived": True})

    def archive_page(self, page_id: str) -> None:
        self.request("PATCH", f"/pages/{page_id}", {"archived": True})

    def append_children(self, block_id: str, blocks: List[Dict[str, Any]]) -> None:
        def is_payload_too_large(exc: NotionError) -> bool:
            text = str(exc)
            return " 413 " in text and (
                "PayloadTooLargeError" in text or "Request body too large" in text
            )

        def append_batch(batch: List[Dict[str, Any]]) -> None:
            if not batch:
                return
            try:
                self.request("PATCH", f"/blocks/{block_id}/children", {"children": batch})
            except NotionError as exc:
                if not is_payload_too_large(exc) or len(batch) == 1:
                    raise
                mid = len(batch) // 2
                append_batch(batch[:mid])
                append_batch(batch[mid:])

        normalized_blocks = normalize_append_blocks(blocks)
        for start in range(0, len(normalized_blocks), 40):
            append_batch(normalized_blocks[start : start + 40])

    def create_child_page(
        self, parent_page_id: str, title: str, icon: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "parent": {"page_id": parent_page_id},
            "properties": {"title": {"title": text_objects(title)}},
        }
        if icon:
            payload["icon"] = icon
        return self.request("POST", "/pages", payload)


def build_page_properties(record: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "标题": {"title": text_objects(record["title"])},
        "分类": {"select": {"name": record["category"]}},
        "标签": {"multi_select": [{"name": tag} for tag in record.get("tags", [])]},
        "状态": {"select": {"name": record["status"]}},
        "自评严重性等级": {"select": {"name": record["severity"]}},
        "CVE": {"rich_text": text_objects(record["cve"])},
        "CNND": {"rich_text": text_objects(record["cnnd"])},
    }


def build_status_properties(status: str, cve: str, cnnd: str) -> Dict[str, Any]:
    return {
        "状态": {"select": {"name": status}},
        "CVE": {"rich_text": text_objects(cve)},
        "CNND": {"rich_text": text_objects(cnnd)},
    }


def resolved_artifact_value(artifact: str) -> str:
    normalized_artifact = str(artifact or "").strip()
    if not normalized_artifact:
        return ""
    try:
        return str(Path(normalized_artifact).expanduser().resolve())
    except OSError:
        return normalized_artifact


def find_record_by_artifact(records: Dict[str, Any], artifact: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    target = resolved_artifact_value(artifact)
    for key, value in records.items():
        candidates = [str(value.get("artifact", ""))]
        aliases = value.get("artifact_aliases")
        if isinstance(aliases, list):
            candidates.extend(str(item) for item in aliases if str(item).strip())
        for candidate in candidates:
            current = resolved_artifact_value(candidate)
            if current == target:
                return key, value
    return None, None


def attach_record_artifact_alias(record: Dict[str, Any], artifact: str) -> bool:
    normalized_artifact = str(artifact or "").strip()
    if not normalized_artifact:
        return False
    try:
        resolved_artifact = str(Path(normalized_artifact).expanduser().resolve())
    except OSError:
        return False

    current_artifact = normalize_text(str(record.get("artifact", "")).strip())
    alias_values = record.get("artifact_aliases")
    aliases = [str(item).strip() for item in alias_values] if isinstance(alias_values, list) else []

    if current_artifact == resolved_artifact or resolved_artifact in aliases:
        return False

    aliases.append(resolved_artifact)
    record["artifact_aliases"] = unique_list(aliases)
    return True


def records_represent_same_finding(existing_state: Dict[str, Any], record: Dict[str, Any]) -> bool:
    existing_artifact = resolved_artifact_value(str(existing_state.get("artifact", "")))
    current_artifact = resolved_artifact_value(str(record.get("artifact", "")))
    if existing_artifact and current_artifact and existing_artifact == current_artifact:
        return True

    existing_fingerprint = normalize_text(str(existing_state.get("fingerprint", "")))
    current_fingerprint = normalize_text(str(record.get("fingerprint", "")))
    if existing_fingerprint and current_fingerprint and existing_fingerprint == current_fingerprint:
        return True

    existing_title = normalize_text(str(existing_state.get("title", "")))
    current_title = normalize_text(str(record.get("title", "")))
    if existing_title and current_title and existing_title == current_title:
        return True

    return False


def allocate_distinct_record_key(records: Dict[str, Any], record: Dict[str, Any], base_key: str) -> str:
    normalized_base = normalize_key(base_key)
    suffixes: List[str] = []

    title_suffix = normalize_key(clean_report_title(str(record.get("title", ""))))
    if title_suffix and title_suffix != normalized_base:
        suffixes.append(title_suffix)

    artifact_path = str(record.get("artifact", "")).strip()
    if artifact_path:
        artifact_suffix = normalize_key(Path(artifact_path).stem)
        if artifact_suffix and artifact_suffix != normalized_base:
            suffixes.append(artifact_suffix)

    fingerprint = normalize_key(str(record.get("fingerprint", ""))[:12])
    if fingerprint and fingerprint != normalized_base:
        suffixes.append(fingerprint)

    for suffix in unique_list(suffixes):
        candidate = normalize_key(f"{normalized_base}-{suffix}")
        existing = records.get(candidate)
        if not isinstance(existing, dict) or records_represent_same_finding(existing, record):
            return candidate

    serial = 2
    while True:
        candidate = normalize_key(f"{normalized_base}-{serial}")
        existing = records.get(candidate)
        if not isinstance(existing, dict) or records_represent_same_finding(existing, record):
            return candidate
        serial += 1


def load_vuln_pipeline_state() -> Dict[str, Any]:
    if not VULN_PIPELINE_STATE_FILE.exists():
        return {}
    try:
        return json.loads(VULN_PIPELINE_STATE_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}


def load_vuln_pipeline_config() -> Dict[str, Any]:
    if not VULN_PIPELINE_CONFIG_FILE.exists():
        return {}
    try:
        return json.loads(VULN_PIPELINE_CONFIG_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}


def iterate_sent_mail_candidates() -> Iterable[Dict[str, Any]]:
    state = load_vuln_pipeline_state()
    for run in state.get("runs", []):
        artifacts = run.get("artifacts", {}) if isinstance(run, dict) else {}
        report_dir_raw = str(artifacts.get("report_dir", "")).strip()
        queue_path_raw = str(artifacts.get("mail_queue", "")).strip()
        if not report_dir_raw or not queue_path_raw:
            continue
        report_dir = Path(report_dir_raw).expanduser()
        queue_path = Path(queue_path_raw).expanduser()
        if not queue_path.is_file():
            continue
        try:
            queue = json.loads(queue_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if not isinstance(queue, list):
            continue
        for item in queue:
            if not isinstance(item, dict):
                continue
            if str(item.get("status", "")).strip() != "sent":
                continue
            vuln_id = str(item.get("vuln_id", "")).strip()
            if not vuln_id:
                continue
            artifact = report_dir / "vulns" / f"{vuln_id}.md"
            yield {
                "run_id": str(run.get("run_id", "")).strip(),
                "repo": str(run.get("repo", "")).strip(),
                "vuln_id": vuln_id,
                "artifact": str(artifact),
                "subject": str(item.get("subject", "")).strip(),
                "title": str(item.get("title", "")).strip(),
                "title_en": str(item.get("title_en", "")).strip(),
                "title_zh": str(item.get("title_zh", "")).strip(),
            }


def resolve_codex_base_url(cfg: Optional[Dict[str, Any]] = None) -> str:
    if cfg:
        value = str(cfg.get("codex_base_url", "") or "").strip()
        if value:
            return value
    return ""


def resolve_codex_api_key(cfg: Optional[Dict[str, Any]] = None) -> str:
    if cfg:
        value = str(cfg.get("codex_api_key", "") or "").strip()
        if value:
            return value
    return ""


def resolve_codex_reasoning_effort(cfg: Optional[Dict[str, Any]] = None) -> str:
    if cfg:
        value = str(cfg.get("codex_reasoning_effort", "") or "").strip()
        if value:
            return value
    return "xhigh"


def codex_env() -> Dict[str, str]:
    env = os.environ.copy()
    cfg = load_vuln_pipeline_config()
    base_url = resolve_codex_base_url(cfg)
    env["HOME"] = str(Path.home())
    env.pop("OPENAI_API_KEY", None)
    env.pop("OPENAI_BASE_URL", None)
    env.pop("BASE_URL", None)
    if base_url:
        api_key = resolve_codex_api_key(cfg)
        if api_key:
            env["OPENAI_API_KEY"] = api_key
        env["OPENAI_BASE_URL"] = base_url
        env["BASE_URL"] = base_url
    return env


def run_codex_match_prompt(prompt: str) -> Dict[str, Any]:
    cfg = load_vuln_pipeline_config()
    model = str(cfg.get("mail_codex_model", "") or cfg.get("codex_model", "")).strip()
    reasoning_effort = resolve_codex_reasoning_effort(cfg)
    timeout = int(cfg.get("mail_codex_timeout_seconds", 1200) or 1200)
    attempts = max(1, int(cfg.get("mail_codex_retry_attempts", 2) or 2))
    output_path = STATE_DIR / "mail_cve_match_last_message.txt"
    log_path = STATE_DIR / "mail_cve_match.log"
    cmd = [
        "codex",
        "exec",
        "--dangerously-bypass-approvals-and-sandbox",
        "--skip-git-repo-check",
        "-C",
        str(WORKSPACE),
        "-c",
        f'model_reasoning_effort="{reasoning_effort}"',
        "--output-last-message",
        str(output_path),
    ]
    if model:
        cmd += ["-m", model]
    cmd += ["-"]
    ensure_state_dir()
    last_error = ""
    for attempt in range(1, attempts + 1):
        if output_path.exists():
            output_path.unlink()
        with log_path.open("a", encoding="utf-8") as log:
            log.write(f"\n$ {' '.join(cmd)}\n")
            log.write(f"[attempt {attempt}/{attempts}]\n")
            log.flush()
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(WORKSPACE),
                    input=prompt,
                    text=True,
                    capture_output=True,
                    timeout=timeout,
                    env=codex_env(),
                )
            except subprocess.TimeoutExpired as exc:
                last_error = f"智能体判断超时: {exc}"
                log.write(f"\n[timeout]\n{last_error}\n")
                if attempt < attempts:
                    time.sleep(min(2 * attempt, 5))
                    continue
                raise SyncError(last_error) from exc
            if proc.stdout:
                log.write(proc.stdout)
            if proc.stderr:
                log.write("\n[stderr]\n")
                log.write(proc.stderr)
        raw = ""
        if output_path.exists():
            raw = output_path.read_text(encoding="utf-8", errors="ignore").strip()
        if not raw:
            raw = (proc.stdout or "").strip()
        if proc.returncode == 0:
            try:
                return load_json_text(raw, "智能体判断结果不是合法 JSON")
            except SyncError as exc:
                last_error = str(exc)
                if attempt < attempts and is_probably_transient_request_error(exc):
                    time.sleep(min(2 * attempt, 5))
                    continue
                raise
        error_tail = normalize_text((proc.stderr or proc.stdout or raw)[-800:])
        last_error = f"智能体判断失败: {error_tail[-500:]}" if error_tail else "智能体判断失败: empty-output"
        if attempt < attempts and is_probably_transient_request_error(Exception(error_tail or last_error)):
            time.sleep(min(2 * attempt, 5))
            continue
        raise SyncError(last_error)
    raise SyncError(last_error or "智能体判断失败: unknown-error")


def build_mail_cve_match_prompt(subject: str, sender: str, body: str, cve: str, candidates: List[Dict[str, Any]]) -> str:
    payload = {
        "email": {
            "subject": subject,
            "sender": sender,
            "body_excerpt": trim_text(body, 6000),
            "cve": cve,
        },
        "candidates": [
            {
                "artifact": item["artifact"],
                "run_id": item["run_id"],
                "repo": item["repo"],
                "vuln_id": item["vuln_id"],
                "mail_subject": item["subject"],
                "title": item["title"],
                "title_en": item["title_en"],
                "title_zh": item["title_zh"],
            }
            for item in candidates
        ],
    }
    return (
        "你在处理漏洞披露邮件归档。目标：判断这封包含真实 CVE 编号的来信，属于下面哪个已发送漏洞。\n"
        "只能根据邮件内容、主题、仓库、漏洞标题等语义判断，不要做模糊猜测。\n"
        "如果无法高置信唯一归属，返回 none。\n"
        "输出必须是 JSON，不要输出任何额外文字。\n"
        'JSON schema: {"decision":"match|none","artifact":"<artifact or empty>","confidence":0-1,"reason":"..."}\n\n'
        + json.dumps(payload, ensure_ascii=False, indent=2)
    )


def build_email_acceptance_prompt(subject: str, sender: str, body: str) -> str:
    payload = {
        "email": {
            "subject": subject,
            "sender": sender,
            "body_excerpt": trim_text(body, 8000),
        }
    }
    return (
        "你在处理漏洞披露邮件收件箱。请判断这封邮件属于哪种结果类型。\n"
        "可选 action 只有四种：\n"
        "1. accepted_with_cve：对方明确接受/受理漏洞，并给出真实 CVE 编号。\n"
        "2. advisory_requested：对方明确要求改走 GitHub Advisory / Security Advisory / 其他新的正式提交流程，且当前邮件不代表已确认漏洞。\n"
        "3. rejected：对方明确表示该问题不视为漏洞、拒绝受理、或给出等价结论。\n"
        "4. none：以上都不满足，例如自动回执、普通沟通、询问细节、讨论修复、没有明确结论等。\n"
        "注意：只有 action=accepted_with_cve 且邮件里存在真实 CVE 编号时，accepted_with_cve 才能为 true。\n"
        "输出必须是 JSON，不要输出任何额外文字。\n"
        'JSON schema: {"action":"accepted_with_cve|advisory_requested|rejected|none","accepted_with_cve":true|false,"cve":"CVE-YYYY-NNNNN or empty","summary_zh":"一句中文摘要","reason":"简短判断依据"}\n\n'
        + json.dumps(payload, ensure_ascii=False, indent=2)
    )


def build_email_summary_prompt(subject: str, sender: str, body: str) -> str:
    payload = {
        "email": {
            "subject": subject,
            "sender": sender,
            "body_excerpt": trim_text(body, 8000),
        }
    }
    return (
        "你在阅读收件箱邮件。请用自然语言生成一条简短中文概括，供用户在手机上快速理解邮件内容。\n"
        "要求：\n"
        "1. 必须基于邮件正文和主题概括真实意思，不能机械摘抄原文。\n"
        "2. 控制在 1 句话，20-60 个汉字优先。\n"
        "3. 不要输出是否属于漏洞邮件、不要输出 JSON 之外的文字、不要加入推测。\n"
        'JSON schema: {"summary_zh":"一句自然语言中文概括"}\n\n'
        + json.dumps(payload, ensure_ascii=False, indent=2)
    )


def summarize_email_locally(subject: str, sender: str, body: str) -> str:
    combined = "\n".join(x for x in (subject, body) if x)
    normalized = normalize_text(combined)
    lowered = normalized.lower()
    cve = parse_cve(combined)
    if cve and any(token in lowered for token in ("reserved", "assigned", "cve-", "已分配", "保留给该问题")):
        return trim_text(f"对方确认该问题已分配 {cve}。", 140)
    if "github advisory" in lowered or "security advisory" in lowered:
        return trim_text("对方要求改走 GitHub Advisory 或正式安全提交流程。", 140)
    if any(token in lowered for token in ("do not consider it a vulnerability", "not a vulnerability", "不视为漏洞", "拒绝受理")):
        return trim_text("对方明确表示当前问题不按漏洞处理。", 140)
    if any(token in lowered for token in ("follow the instructions", "security page", "security policy", "report the issue")):
        return trim_text("对方要求按项目安全页面或既定流程继续提交问题。", 140)
    subject_only = normalize_text(re.sub(r"^(re|fw|fwd)\s*[:：]\s*", "", subject, flags=re.I))
    if subject_only:
        return trim_text(subject_only, 140)
    sender_only = normalize_text(sender)
    if sender_only:
        return trim_text(f"{sender_only} 发来一封需要跟进的邮件。", 140)
    return ""


def assess_email_acceptance_locally(subject: str, sender: str, body: str) -> Dict[str, Any]:
    combined = "\n".join(x for x in (subject, sender, body) if x)
    normalized = normalize_text(combined)
    lowered = normalized.lower()
    cve = parse_cve(combined) or ""
    if cve and any(
        token in lowered
        for token in (
            "reserved",
            "assigned",
            "have reserved",
            "has been assigned",
            "已分配",
            "保留给该问题",
        )
    ):
        return {
            "action": "accepted_with_cve",
            "accepted_with_cve": True,
            "cve": cve,
            "summary_zh": trim_text(f"对方确认该问题已受理，并给出 {cve}。", 140),
            "reason": "local-cve-assignment-match",
        }
    if any(token in lowered for token in ("github advisory", "security advisory", "security policy", "follow the instructions on this page")):
        return {
            "action": "advisory_requested",
            "accepted_with_cve": False,
            "cve": "",
            "summary_zh": "对方要求改走正式安全提交流程，当前邮件不算漏洞确认。",
            "reason": "local-advisory-request-match",
        }
    if any(token in lowered for token in ("do not consider it a vulnerability", "not a vulnerability", "不视为漏洞", "拒绝受理")):
        return {
            "action": "rejected",
            "accepted_with_cve": False,
            "cve": "",
            "summary_zh": "对方明确表示当前问题不按漏洞处理。",
            "reason": "local-rejection-match",
        }
    return {
        "action": "none",
        "accepted_with_cve": False,
        "cve": "",
        "summary_zh": summarize_email_locally(subject, sender, body),
        "reason": "local-no-decision",
    }


def local_candidate_match(
    subject: str,
    sender: str,
    body: str,
    cve: str,
    candidates: List[Dict[str, Any]],
) -> Dict[str, Any]:
    email_text = "\n".join(x for x in (subject, sender, body, cve) if x)
    email_norm = normalize_match_text(email_text)
    subject_norm = normalize_match_text(subject)
    repo_hint = infer_repo_hint(subject, body, sender)
    scored: List[Tuple[int, Dict[str, Any], List[str]]] = []
    for candidate in candidates:
        score = 0
        reasons: List[str] = []
        candidate_subject = str(candidate.get("subject", "")).strip()
        candidate_repo = str(candidate.get("repo", "")).strip()
        titles = [
            candidate_subject,
            str(candidate.get("title", "")).strip(),
            str(candidate.get("title_en", "")).strip(),
            str(candidate.get("title_zh", "")).strip(),
            str(candidate.get("vuln_id", "")).strip(),
        ]
        normalized_titles = [normalize_match_text(item) for item in titles if item]
        if candidate_repo and repo_hint and candidate_repo.lower() == repo_hint.lower():
            score += 6
            reasons.append("repo")
        for normalized_title, original_title in zip(normalized_titles, [item for item in titles if item]):
            if subject_norm and normalized_title and subject_norm == normalized_title:
                score += 12
                reasons.append(f"subject={original_title}")
                break
        if candidate_subject and normalize_match_text(candidate_subject) in email_norm:
            score += 10
            reasons.append("thread-subject")
        for item in normalized_titles:
            if len(item) >= 16 and item in email_norm:
                score += 5
                reasons.append("title-fragment")
                break
        if cve and cve in body and str(candidate.get("artifact", "")).strip():
            score += 1
        scored.append((score, candidate, reasons))
    scored.sort(key=lambda item: item[0], reverse=True)
    if not scored or scored[0][0] < 10:
        return {"decision": "none", "reason": "local-no-confident-match"}
    top_score, top_candidate, top_reasons = scored[0]
    second_score = scored[1][0] if len(scored) > 1 else -1
    if second_score >= top_score - 2:
        return {"decision": "none", "reason": "local-ambiguous-match"}
    return {
        "decision": "match",
        "artifact": str(top_candidate.get("artifact", "")).strip(),
        "reason": "local-match:" + ",".join(top_reasons[:3]),
        "confidence": min(0.99, 0.55 + top_score / 25.0),
        "candidate": top_candidate,
    }


def summarize_email_natural_language(subject: str, sender: str, body: str) -> str:
    if not normalize_text("\n".join(x for x in (subject, sender, body) if x)):
        return ""
    prompt = build_email_summary_prompt(subject, sender, body)
    try:
        result = run_codex_match_prompt(prompt)
        summary = trim_text(normalize_text(str(result.get("summary_zh", ""))), 140)
        if summary:
            return summary
    except SyncError:
        pass
    return summarize_email_locally(subject, sender, body)


def ensure_mail_todo_file() -> Path:
    path = MAIL_TODO_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text(MAIL_TODO_DEFAULT, encoding="utf-8")
    return path


def build_email_todo_prompt(subject: str, sender: str, body: str, current_todo: str) -> str:
    payload = {
        "email": {
            "subject": subject,
            "sender": sender,
            "body_excerpt": trim_text(body, 8000),
        },
        "current_todo_markdown": current_todo,
    }
    return (
        "你在维护一个长期待办记忆文件。请阅读邮件内容，并判断这封邮件是否带来了需要跨天持续跟进的事项，"
        "从而需要更新长期待办。\n"
        "只有在以下情况之一出现时，should_update 才能为 true：\n"
        "1. 对方要求你补材料、补复现、补说明、等待你回复。\n"
        "2. 对方给出新的后续动作、时间要求、流程要求或待跟进事项。\n"
        "3. 邮件明确改变了已有待办的状态（例如已完成、已关闭、无需再跟进）。\n"
        "如果只是普通通知、自动回执、无动作要求的闲聊、测试邮件，或者内容已被当前待办完整覆盖，则返回 false。\n"
        "输出必须是 JSON，不要输出额外文字。\n"
        'JSON schema: {"should_update":true|false,"summary_zh":"一句中文说明","reason":"简短依据","updated_markdown":"更新后的完整 markdown；若不更新则为空"}\n\n'
        + json.dumps(payload, ensure_ascii=False, indent=2)
    )


def update_mail_todo_memory(subject: str, sender: str, body: str) -> Dict[str, Any]:
    path = ensure_mail_todo_file()
    current = path.read_text(encoding="utf-8", errors="ignore")
    if not normalize_text("\n".join(x for x in (subject, sender, body) if x)):
        return {"updated": False, "path": str(path), "summary_zh": "", "reason": "empty-email"}
    prompt = build_email_todo_prompt(subject, sender, body, current)
    try:
        result = run_codex_match_prompt(prompt)
    except SyncError as exc:
        return {
            "updated": False,
            "path": str(path),
            "summary_zh": "智能体判断失败，已跳过长期待办自动更新。",
            "reason": normalize_text(str(exc)) or "codex-unavailable",
        }
    should_update = bool(result.get("should_update"))
    summary_zh = trim_text(normalize_text(str(result.get("summary_zh", ""))), 140)
    reason = trim_text(normalize_text(str(result.get("reason", ""))), 220)
    updated_markdown = str(result.get("updated_markdown", "")).strip()
    if not should_update:
        return {
            "updated": False,
            "path": str(path),
            "summary_zh": summary_zh,
            "reason": reason or "no-update-needed",
        }
    if not updated_markdown:
        return {
            "updated": False,
            "path": str(path),
            "summary_zh": summary_zh,
            "reason": reason or "missing-updated-markdown",
        }
    next_text = updated_markdown.strip() + "\n"
    changed = next_text != current
    if changed:
        path.write_text(next_text, encoding="utf-8")
    return {
        "updated": changed,
        "path": str(path),
        "summary_zh": summary_zh or ("已更新长期待办记忆。" if changed else "长期待办无需变化。"),
        "reason": reason or ("todo-updated" if changed else "unchanged"),
    }


def assess_email_acceptance(subject: str, sender: str, body: str) -> Dict[str, Any]:
    combined = "\n".join(x for x in (subject, sender, body) if x)
    normalized = normalize_text(combined).lower()
    advisory_markers = (
        "per our security policy",
        "submitted via the github advisory system",
        "submitted through the github advisory system",
        "github advisory system",
        "github advisory",
        "security advisory",
    )
    non_confirmation_markers = (
        "not a confirmation nor validation of the report",
        "not a confirmation or validation of the report",
        "does not confirm or validate the report",
    )
    if any(marker in normalized for marker in advisory_markers) and any(
        marker in normalized for marker in non_confirmation_markers
    ):
        return {
            "action": "advisory_requested",
            "accepted_with_cve": False,
            "cve": "",
            "summary_zh": "对方明确要求改走 GitHub Advisory 提交流程，并说明当前邮件不构成漏洞确认或验证。",
            "reason": "matched-explicit-advisory-request-template",
        }

    prompt = build_email_acceptance_prompt(subject, sender, body)
    try:
        result = run_codex_match_prompt(prompt)
    except SyncError:
        return assess_email_acceptance_locally(subject, sender, body)
    action = normalize_text(str(result.get("action", ""))).lower() or "none"
    if action not in {"accepted_with_cve", "advisory_requested", "rejected", "none"}:
        action = "none"
    accepted = bool(result.get("accepted_with_cve")) or action == "accepted_with_cve"
    cve = normalize_text(str(result.get("cve", "")))
    if cve and not parse_cve(cve):
        cve = ""
    if accepted and not cve:
        accepted = False
        action = "none"
    return {
        "action": action,
        "accepted_with_cve": accepted,
        "cve": cve,
        "summary_zh": trim_text(normalize_text(str(result.get("summary_zh", ""))), 140),
        "reason": trim_text(normalize_text(str(result.get("reason", ""))), 220),
    }


def choose_pipeline_record_with_agent(
    subject: str,
    sender: str,
    body: str,
    cve: str,
    allowed_cve_values: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    local_state = load_state()
    records = local_state.setdefault("records", {})
    candidates: List[Dict[str, Any]] = []
    allowed = {normalize_text(item) for item in (allowed_cve_values or []) if normalize_text(item)}
    for candidate in iterate_sent_mail_candidates():
        artifact = str(candidate.get("artifact", "")).strip()
        if not artifact:
            continue
        _, record = find_record_by_artifact(records, artifact)
        if not record:
            continue
        current_cve = str(record.get("cve", "")).strip()
        if allowed:
            if current_cve not in allowed:
                continue
        elif current_cve not in {"漏洞已提交", cve}:
            continue
        candidates.append(candidate)

    if not candidates:
        return {"decision": "none", "reason": "no-candidates"}

    prompt = build_mail_cve_match_prompt(subject, sender, body, cve, candidates)
    try:
        judgement = run_codex_match_prompt(prompt)
    except SyncError:
        return local_candidate_match(subject, sender, body, cve, candidates)
    decision = str(judgement.get("decision", "")).strip().lower()
    artifact = str(judgement.get("artifact", "")).strip()
    if decision != "match" or not artifact:
        return {"decision": "none", "reason": str(judgement.get("reason", "")).strip() or "agent-none"}

    for candidate in candidates:
        if str(candidate.get("artifact", "")).strip() == artifact:
            return {
                "decision": "match",
                "artifact": artifact,
                "reason": str(judgement.get("reason", "")).strip(),
                "confidence": judgement.get("confidence", 0),
                "candidate": candidate,
            }
    return {"decision": "none", "reason": "agent-returned-unknown-artifact"}


def find_record_by_canonical_key_for_artifact(
    records: Dict[str, Any],
    artifact: str,
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    artifact_path = Path(artifact).expanduser()
    if not artifact_path.exists():
        return None, None
    repo = ""
    repo_dir = ""
    target = str(artifact_path.resolve())
    state = load_vuln_pipeline_state()
    for run in state.get("runs", []):
        if not isinstance(run, dict):
            continue
        artifacts = run.get("artifacts", {}) if isinstance(run.get("artifacts"), dict) else {}
        report_dir_raw = str(artifacts.get("report_dir", "")).strip()
        if not report_dir_raw:
            continue
        report_dir = Path(report_dir_raw).expanduser()
        candidate = report_dir / "vulns" / artifact_path.name
        try:
            if str(candidate.resolve()) != target:
                continue
        except FileNotFoundError:
            continue
        repo = str(run.get("repo", "")).strip()
        repo_dir = str(artifacts.get("repo_dir", "")).strip()
        break
    try:
        record = build_pipeline_record(artifact_path, repo, repo_dir)
    except Exception:
        return None, None
    key = normalize_text(str(record.get("key", "")))
    if not key:
        return None, None
    existing = records.get(key)
    if isinstance(existing, dict) and records_represent_same_finding(existing, record):
        return key, existing
    for candidate_key, candidate in records.items():
        normalized_candidate_key = normalize_text(str(candidate_key))
        if not normalized_candidate_key.startswith(f"{key}-"):
            continue
        if isinstance(candidate, dict) and records_represent_same_finding(candidate, record):
            return normalized_candidate_key, candidate
    return None, None


def apply_pipeline_email_followup(subject: str, sender: str, body: str, assessment: Dict[str, Any]) -> Dict[str, Any]:
    action = normalize_text(str(assessment.get("action", ""))).lower() or "none"
    cve = normalize_text(str(assessment.get("cve", "")))
    if action == "accepted_with_cve":
        return promote_pipeline_cve_from_email(subject, sender, body, cve)

    update_map = {
        "advisory_requested": "需改用 GitHub Advisory 提交",
        "rejected": "已拒绝",
    }
    target_cve = update_map.get(action, "")
    if not target_cve:
        return {"ok": True, "updated": False, "reason": "no-followup-action"}

    selection = choose_pipeline_record_with_agent(
        subject,
        sender,
        body,
        "",
        allowed_cve_values=("漏洞已提交", "未发送", target_cve),
    )
    if selection.get("decision") != "match":
        return {"ok": True, "updated": False, "reason": selection.get("reason", "agent-none"), "action": action}

    best = dict(selection.get("candidate") or {})
    artifact = str(selection.get("artifact", "")).strip()
    local_state = load_state()
    records = local_state.setdefault("records", {})
    _, existing = find_record_by_artifact(records, artifact)
    current_cve = str((existing or {}).get("cve", "")).strip()
    if current_cve == target_cve:
        return {
            "ok": True,
            "updated": False,
            "reason": "already-updated",
            "action": action,
            "artifact": artifact,
            "run_id": best.get("run_id", ""),
            "vuln_id": best.get("vuln_id", ""),
            "repo": best.get("repo", ""),
        }

    result = update_record_submission_status(artifact, cve=target_cve)
    result.update(
        {
            "updated": True,
            "action": action,
            "artifact": artifact,
            "run_id": best.get("run_id", ""),
            "vuln_id": best.get("vuln_id", ""),
            "repo": best.get("repo", ""),
            "matched_subject": best.get("subject", ""),
            "reason": selection.get("reason", ""),
            "confidence": selection.get("confidence", 0),
        }
    )
    return result


def promote_pipeline_cve_from_email(subject: str, sender: str, body: str, cve: str = "") -> Dict[str, Any]:
    combined = "\n".join(x for x in (subject, sender, body) if x)
    cve = normalize_text(cve) or parse_cve(combined) or ""
    if not cve:
        return {"ok": True, "updated": False, "reason": "no-cve"}

    selection = choose_pipeline_record_with_agent(subject, sender, body, cve)
    if selection.get("decision") != "match":
        return {"ok": True, "updated": False, "reason": selection.get("reason", "agent-none"), "cve": cve}

    best = dict(selection.get("candidate") or {})
    artifact = str(selection.get("artifact", "")).strip()
    local_state = load_state()
    records = local_state.setdefault("records", {})
    _, existing = find_record_by_artifact(records, artifact)
    current_cve = str((existing or {}).get("cve", "")).strip()
    if current_cve == cve:
        return {
            "ok": True,
            "updated": False,
            "reason": "already-updated",
            "cve": cve,
            "artifact": artifact,
            "run_id": best.get("run_id", ""),
            "vuln_id": best.get("vuln_id", ""),
            "reason": selection.get("reason", ""),
        }

    result = update_record_submission_status(artifact, cve=cve)
    result.update(
        {
            "updated": True,
            "artifact": artifact,
            "run_id": best.get("run_id", ""),
            "vuln_id": best.get("vuln_id", ""),
            "repo": best.get("repo", ""),
            "matched_subject": best.get("subject", ""),
            "reason": selection.get("reason", ""),
            "confidence": selection.get("confidence", 0),
        }
    )
    return result


def update_record_submission_status(
    artifact: str,
    *,
    status: Optional[str] = None,
    cve: Optional[str] = None,
    cnnd: Optional[str] = None,
) -> Dict[str, Any]:
    api_key = load_notion_api_key()
    if not api_key:
        raise SyncError("未找到 Notion API key")

    artifact_path = Path(artifact).expanduser()
    if not artifact_path.exists():
        raise SyncError(f"漏洞文件不存在: {artifact_path}")

    with StateLock():
        state = load_state()
        records = state.setdefault("records", {})
        key, existing_state = find_record_by_artifact(records, str(artifact_path))
        resolved_by = "artifact"
        if not existing_state or not key:
            key, existing_state = find_record_by_canonical_key_for_artifact(records, str(artifact_path))
            resolved_by = "canonical_key"
        if not existing_state or not key:
            raise SyncError(f"未找到对应 Notion 记录: {artifact_path}")
        if resolved_by == "canonical_key":
            current_artifact = str(artifact_path.resolve())
            previous_artifact = normalize_text(str(existing_state.get("artifact", "")).strip())
            alias_values = existing_state.get("artifact_aliases")
            aliases = [str(item).strip() for item in alias_values] if isinstance(alias_values, list) else []
            if previous_artifact and previous_artifact != current_artifact:
                aliases.append(previous_artifact)
            existing_state["artifact"] = current_artifact
            if aliases:
                existing_state["artifact_aliases"] = unique_list(aliases)

        page_id = str(existing_state.get("page_id", "")).strip()
        if not page_id:
            raise SyncError(f"Notion 记录缺少 page_id: {artifact_path}")

        next_status = normalize_text(status) or str(existing_state.get("status", "")).strip() or "完成"
        next_cve = normalize_text(cve or str(existing_state.get("cve", "")).strip() or "未发送")
        next_cnnd = normalize_text(cnnd or str(existing_state.get("cnnd", "")).strip() or "待提交")

        client = NotionClient(api_key, str(existing_state.get("data_source_id", DEFAULT_DATA_SOURCE_ID)))
        client.update_page(page_id, build_status_properties(next_status, next_cve, next_cnnd))

        page = client.get_page(page_id)
        props = page.get("properties", {})
        actual_status = (props.get("状态", {}).get("select") or {}).get("name", "")
        actual_cve = "".join(x.get("plain_text", "") for x in props.get("CVE", {}).get("rich_text", []))
        actual_cnnd = "".join(x.get("plain_text", "") for x in props.get("CNND", {}).get("rich_text", []))
        if actual_status != next_status or actual_cve != next_cve or actual_cnnd != next_cnnd:
            raise SyncError(
                "Notion 状态回写校验失败："
                f"状态={actual_status!r}, CVE={actual_cve!r}, CNND={actual_cnnd!r}"
            )

        existing_state["status"] = next_status
        existing_state["cve"] = next_cve
        existing_state["cnnd"] = next_cnnd
        existing_state["updated_at"] = now_iso()
        save_state(state)
        return {
            "ok": True,
            "key": key,
            "page_id": page_id,
            "status": next_status,
            "cve": next_cve,
            "cnnd": next_cnnd,
        }


def purge_email_records() -> Dict[str, Any]:
    api_key = load_notion_api_key()
    if not api_key:
        raise SyncError("未找到 Notion API key")

    purged: List[Dict[str, str]] = []
    with StateLock():
        state = load_state()
        records = state.setdefault("records", {})
        email_keys = [key for key, record in records.items() if str(record.get("source", "")).strip() == "email"]
        if not email_keys:
            return {"ok": True, "purged": [], "count": 0}

        client = NotionClient(api_key, DEFAULT_DATA_SOURCE_ID)
        for key in email_keys:
            record = dict(records.get(key) or {})
            page_id = str(record.get("page_id", "")).strip()
            if page_id:
                client.archive_page(page_id)
            purged.append(
                {
                    "key": key,
                    "page_id": page_id,
                    "title": str(record.get("title", "")).strip(),
                }
            )
            records.pop(key, None)
        save_state(state)
    return {"ok": True, "purged": purged, "count": len(purged)}


def full_reset_page(client: NotionClient, page_id: str, record: Dict[str, Any]) -> Dict[str, str]:
    for block in client.list_children(page_id):
        if block.get("type") == "child_page":
            client.archive_page(block["id"])
        else:
            client.archive_block(block["id"])
    client.append_children(page_id, record["parent_blocks"])
    child_ids: Dict[str, str] = {}
    for title, spec in record["child_pages"].items():
        child = client.create_child_page(page_id, title, icon=spec.get("icon"))
        child_id = child["id"]
        child_ids[title] = child_id
        client.append_children(child_id, spec.get("blocks", []))
    return child_ids


def preserve_parent_upsert_children(client: NotionClient, page_id: str, record: Dict[str, Any]) -> Dict[str, str]:
    existing = client.list_children(page_id)
    child_map = {
        block.get("child_page", {}).get("title", ""): block["id"]
        for block in existing
        if block.get("type") == "child_page"
    }
    child_ids: Dict[str, str] = {}
    for title, spec in record["child_pages"].items():
        child_id = child_map.get(title)
        if not child_id:
            child = client.create_child_page(page_id, title, icon=spec.get("icon"))
            child_id = child["id"]
        else:
            client.update_page(child_id, icon=spec.get("icon"))
        for block in client.list_children(child_id):
            client.archive_block(block["id"])
        client.append_children(child_id, spec.get("blocks", []))
        child_ids[title] = child_id
    return child_ids


def verify_sync(client: NotionClient, page_id: str, record: Dict[str, Any]) -> Dict[str, Any]:
    issues: List[str] = []
    page = client.get_page(page_id)
    props = page.get("properties", {})

    title = "".join(x.get("plain_text", "") for x in props.get("标题", {}).get("title", []))
    if title != record["title"]:
        issues.append(f"标题={title!r}")

    category = (props.get("分类", {}).get("select") or {}).get("name", "")
    if category != record["category"]:
        issues.append(f"分类={category!r}")

    status = (props.get("状态", {}).get("select") or {}).get("name", "")
    if status != record["status"]:
        issues.append(f"状态={status!r}")

    severity = (props.get("自评严重性等级", {}).get("select") or {}).get("name", "")
    if severity != record["severity"]:
        issues.append(f"严重性={severity!r}")

    cve = "".join(x.get("plain_text", "") for x in props.get("CVE", {}).get("rich_text", []))
    if cve != record["cve"]:
        issues.append(f"CVE={cve!r}")

    cnnd = "".join(x.get("plain_text", "") for x in props.get("CNND", {}).get("rich_text", []))
    if cnnd != record["cnnd"]:
        issues.append(f"CNND={cnnd!r}")

    tags = sorted(x.get("name", "") for x in props.get("标签", {}).get("multi_select", []))
    if tags != sorted(record.get("tags", [])):
        issues.append(f"标签={tags!r}")

    if not same_icon(page.get("icon"), record.get("icon")):
        issues.append(f"父页面图标={page.get('icon')!r}")

    top_children = client.list_children(page_id)
    child_titles = sorted(
        block.get("child_page", {}).get("title", "")
        for block in top_children
        if block.get("type") == "child_page"
    )
    expected_children = sorted(record["child_pages"].keys())
    if child_titles != expected_children:
        issues.append(f"子页面={child_titles!r}")

    for title in expected_children:
        child_block = next(
            (
                block
                for block in top_children
                if block.get("type") == "child_page"
                and block.get("child_page", {}).get("title", "") == title
            ),
            None,
        )
        if not child_block:
            continue
        if not client.list_children(child_block["id"]):
            issues.append(f"{title}=EMPTY")
            continue
        child_page = client.get_page(child_block["id"])
        expected_icon = record["child_pages"][title].get("icon")
        if not same_icon(child_page.get("icon"), expected_icon):
            issues.append(f"{title}=ICON_MISMATCH")

    return {"ok": not issues, "issues": issues}


def sync_record(record: Dict[str, Any], *, database_url: str, data_source_id: str) -> Dict[str, Any]:
    api_key = load_notion_api_key()
    if not api_key:
        raise SyncError("未找到 Notion API key")

    validate_record_structure(record)
    record = dict(record)

    with StateLock():
        state = load_state()
        records = state.setdefault("records", {})
        existing_key = record["key"]
        existing_state = records.get(existing_key)
        artifact = str(record.get("artifact", "")).strip()
        if artifact:
            artifact_key, artifact_state = find_record_by_artifact(records, artifact)
            if artifact_state:
                existing_key = artifact_key or existing_key
                existing_state = artifact_state
        if existing_state and not records_represent_same_finding(existing_state, record):
            distinct_key = allocate_distinct_record_key(records, record, existing_key)
            if distinct_key != record["key"]:
                record["key"] = distinct_key
                existing_key = distinct_key
                existing_state = records.get(existing_key)
        quality_score = record_quality_score(record)
        if (
            existing_state
            and existing_state.get("fingerprint") == record["fingerprint"]
            and existing_state.get("sync_version") == SYNC_VERSION
            and existing_state.get("verified")
            and not existing_state.get("notion_sync_degraded")
        ):
            if attach_record_artifact_alias(existing_state, artifact):
                save_state(state)
            return {
                "ok": True,
                "skipped": True,
                "reason": "unchanged",
                "page_id": existing_state.get("page_id"),
                "title": record["title"],
                "key": existing_key,
            }
        if (
            existing_state
            and existing_state.get("sync_version") == SYNC_VERSION
            and existing_state.get("verified")
            and not existing_state.get("notion_sync_degraded")
            and existing_state.get("quality_score", -1) >= quality_score
        ):
            if attach_record_artifact_alias(existing_state, artifact):
                save_state(state)
            return {
                "ok": True,
                "skipped": True,
                "reason": "lower-quality-duplicate",
                "page_id": existing_state.get("page_id"),
                "title": existing_state.get("title", record["title"]),
                "key": existing_key,
            }

        client = NotionClient(api_key, data_source_id)
        page_id = existing_state.get("page_id") if existing_state else ""
        created = False
        page_from_state = bool(existing_state and page_id)

        if page_id:
            try:
                client.get_page(page_id)
            except Exception:
                page_id = ""

        if not page_id:
            existing_page = client.find_page_by_title(record["title"])
            if existing_page:
                page_id = existing_page["id"]
            else:
                page = client.create_database_page(build_page_properties(record), icon=record.get("icon"))
                page_id = page["id"]
                created = True

        client.update_page(page_id, build_page_properties(record), icon=record.get("icon"))

        sync_used_degraded_record = False
        sync_degraded_reason = ""
        record_to_sync = record
        try:
            if created or page_from_state:
                child_ids = full_reset_page(client, page_id, record_to_sync)
            else:
                child_ids = preserve_parent_upsert_children(client, page_id, record_to_sync)
        except NotionError as exc:
            if not is_cloudflare_block_error(exc):
                raise
            sync_used_degraded_record = True
            sync_degraded_reason = normalize_text(str(exc))[:500]
            record_to_sync = build_degraded_notion_record(record, sync_degraded_reason)
            if created or page_from_state:
                child_ids = full_reset_page(client, page_id, record_to_sync)
            else:
                child_ids = preserve_parent_upsert_children(client, page_id, record_to_sync)

        verification = verify_sync(client, page_id, record_to_sync)
        if existing_key != record["key"]:
            records.pop(existing_key, None)
        records[record["key"]] = {
            "page_id": page_id,
            "title": record["title"],
            "source": record["source"],
            "fingerprint": record["fingerprint"],
            "status": record["status"],
            "cve": record["cve"],
            "cnnd": record["cnnd"],
            "sync_version": SYNC_VERSION,
            "verified": verification["ok"],
            "verification": verification,
            "updated_at": now_iso(),
            "database_url": database_url,
            "data_source_id": data_source_id,
            "child_pages": child_ids,
            "icon": record.get("icon"),
            "artifact": record.get("artifact", ""),
            "notion_sync_degraded": sync_used_degraded_record,
            "notion_sync_degraded_reason": sync_degraded_reason,
            "repo_dir": record.get("repo_dir", ""),
            "quality_score": quality_score,
        }
        if existing_state:
            records[record["key"]]["created_at"] = existing_state.get("created_at", now_iso())
        else:
            records[record["key"]]["created_at"] = now_iso()
        save_state(state)

        if not verification["ok"]:
            raise SyncError("Notion 同步校验失败：" + "; ".join(verification["issues"]))

        return {
            "ok": True,
            "created": created,
            "updated": not created,
            "page_id": page_id,
            "title": record["title"],
            "key": record["key"],
            "verified": True,
            "degraded": sync_used_degraded_record,
        }


def main() -> int:
    ap = argparse.ArgumentParser(description="Sync vulnerability records into the Notion 0day database")
    ap.add_argument("--source", choices=("pipeline", "email"))
    ap.add_argument("--vuln-file")
    ap.add_argument("--repo", default="")
    ap.add_argument("--repo-dir", default="")
    ap.add_argument("--subject", default="")
    ap.add_argument("--sender", default="")
    ap.add_argument("--body-file")
    ap.add_argument("--update-artifact", default="")
    ap.add_argument("--update-status", default="")
    ap.add_argument("--update-cve", default="")
    ap.add_argument("--update-cnnd", default="")
    ap.add_argument("--database-url", default=DEFAULT_DATABASE_URL)
    ap.add_argument("--data-source-id", default=DEFAULT_DATA_SOURCE_ID)
    ap.add_argument("--gateway-url", default="")
    ap.add_argument("--browser-profile", default="")
    args = ap.parse_args()

    try:
        if args.update_artifact:
            result = update_record_submission_status(
                args.update_artifact,
                status=args.update_status,
                cve=args.update_cve or None,
                cnnd=args.update_cnnd or None,
            )
        elif args.source == "pipeline":
            if not args.vuln_file:
                raise SyncError("--source pipeline 需要 --vuln-file")
            vuln_file = Path(args.vuln_file).expanduser()
            if not vuln_file.exists():
                raise SyncError(f"漏洞文件不存在: {vuln_file}")
            record = build_pipeline_record(vuln_file, args.repo.strip(), args.repo_dir.strip())
            result = sync_record(record, database_url=args.database_url, data_source_id=args.data_source_id)
        elif args.source == "email":
            body = ""
            if args.body_file:
                body_path = Path(args.body_file).expanduser()
                if body_path.exists():
                    body = body_path.read_text(encoding="utf-8", errors="ignore")
            mail_summary = summarize_email_natural_language(args.subject, args.sender, body)
            todo_update = update_mail_todo_memory(args.subject, args.sender, body)
            assessment = assess_email_acceptance(args.subject, args.sender, body)
            combined = "\n".join(x for x in (args.subject, args.sender, body) if x)
            should_apply_followup = assessment.get("action") in {
                "accepted_with_cve",
                "advisory_requested",
                "rejected",
            }
            if not is_vulnerability_related(combined) and not should_apply_followup:
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "skipped": True,
                            "reason": "not-vulnerability-related",
                            "subject": normalize_text(args.subject),
                            "mail_summary": mail_summary,
                            "mail_todo_update": todo_update,
                            "mail_assessment": assessment,
                        },
                        ensure_ascii=False,
                    )
                )
                return 0
            result = {
                "ok": True,
                "source": "email",
                "mail_summary": mail_summary,
                "mail_todo_update": todo_update,
                "mail_assessment": assessment,
            }
            followup = apply_pipeline_email_followup(args.subject, args.sender, body, assessment)
            if followup.get("updated"):
                result["pipeline_followup_applied"] = {
                    "action": followup.get("action", ""),
                    "cve": followup.get("cve", ""),
                    "artifact": followup.get("artifact", ""),
                    "run_id": followup.get("run_id", ""),
                    "vuln_id": followup.get("vuln_id", ""),
                    "repo": followup.get("repo", ""),
                }
            elif followup.get("reason") not in {"", "no-followup-action", "no-cve"}:
                result["pipeline_followup_skipped"] = {
                    "action": followup.get("action", ""),
                    "reason": followup.get("reason", ""),
                    "cve": followup.get("cve", ""),
                }
        else:
            raise SyncError("需要提供 --source 或 --update-artifact")
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
