#!/opt/homebrew/bin/python3
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
CONTEXT_KEYWORDS = (
    "security",
    "vulnerability",
    "responsible disclosure",
    "report a vulnerability",
    "report security",
    "cve",
    "advisory",
    "漏洞",
    "安全",
    "披露",
)
BLACKLIST = {
    "security@github.com",
    "security-advisories@github.com",
}
THIRD_PARTY_ROOT_PARTS = {
    "contrib",
    "vendor",
    "third_party",
    "third-party",
    "external",
    "externals",
    "deps",
    "dependency",
    "dependencies",
    "submodules",
}
ORG_DEFAULTS = {
    "apache": {
        "recipient_email": "security@apache.org",
        "recipient_name": "Apache Security Team",
        "notes": "Apache 项目默认向 security@apache.org 披露安全问题；仓库未给出更具体安全邮箱时优先使用该地址。",
        "confidence": 0.95,
    }
}


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def repo_slug(repo: str) -> str:
    value = repo.strip().rstrip("/")
    if not value:
        return ""
    return value.rsplit("/", 1)[-1]


def repo_owner(repo: str) -> str:
    value = repo.strip().strip("/")
    if "/" not in value:
        return ""
    return value.split("/", 1)[0].lower()


def framework_label(repo: str) -> str:
    slug = repo_slug(repo)
    parts = [part for part in re.split(r"[-_]+", slug) if part]
    return " ".join(part[:1].upper() + part[1:] for part in parts) or repo or "目标框架"


def preferred_files(repo_dir: Path) -> List[Path]:
    candidates: List[Path] = []
    for rel in (
        "SECURITY.md",
        ".github/SECURITY.md",
        "docs/SECURITY.md",
        "security.md",
        "README.md",
        "README.rst",
        "CONTRIBUTING.md",
    ):
        path = repo_dir / rel
        if path.exists():
            candidates.append(path)
    for pattern in ("**/*SECURITY*.md", "**/*security*.md"):
        for path in repo_dir.glob(pattern):
            if path.is_file() and path not in candidates:
                candidates.append(path)
    return candidates[:40]


def snippet(lines: List[str], line_no: int) -> str:
    start = max(0, line_no - 3)
    end = min(len(lines), line_no + 2)
    return "\n".join(line.rstrip() for line in lines[start:end]).strip()


def score_email(email: str, context: str, path: Path) -> int:
    lower_email = email.lower()
    lower_context = context.lower()
    score = 0
    if path.name.lower().startswith("security"):
        score += 80
    if "security" in lower_email or "cve" in lower_email or "vuln" in lower_email:
        score += 50
    keyword_hits = sum(1 for item in CONTEXT_KEYWORDS if item in lower_context)
    score += keyword_hits * 12
    if "github.com" in lower_email:
        score -= 120
    if lower_email in BLACKLIST:
        score -= 200
    return score


def scan_file(path: Path) -> List[Dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return []
    lines = text.splitlines()
    results: List[Dict[str, Any]] = []
    for idx, line in enumerate(lines, start=1):
        for match in EMAIL_RE.finditer(line):
            email = match.group(0)
            context = snippet(lines, idx)
            results.append(
                {
                    "email": email,
                    "source_file": str(path),
                    "source_line": idx,
                    "source_excerpt": context,
                    "score": score_email(email, context, path),
                }
            )
    return results


def owner_default_route(repo: str) -> Dict[str, Any] | None:
    owner = repo_owner(repo)
    if not owner:
        return None
    entry = ORG_DEFAULTS.get(owner)
    if not entry:
        return None
    return {
        "ok": True,
        "checked_at": now_iso(),
        "repo": repo,
        "framework": framework_label(repo),
        "recipient_email": entry["recipient_email"],
        "recipient_name": entry["recipient_name"],
        "source_type": "framework_default",
        "source_location": f"org_default:{owner}",
        "confidence": entry["confidence"],
        "notes": entry["notes"],
    }


def finding_path_bias(path: Path, repo_dir: Path) -> int:
    try:
        rel = path.resolve().relative_to(repo_dir.resolve())
    except Exception:
        rel = path
    parts = tuple(part.lower() for part in rel.parts)
    score = 0
    if any(part in THIRD_PARTY_ROOT_PARTS for part in parts):
        score -= 260
    if parts[:1] == ("vendor",):
        score -= 220
    if parts[:1] == (".github",) and path.name.lower() == "security.md":
        score += 90
    elif len(parts) == 1 and path.name.lower() == "security.md":
        score += 110
    elif len(parts) == 1 and path.name.lower().startswith("readme"):
        score += 10
    return score


def choose_route(repo: str, repo_dir: Path) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    for path in preferred_files(repo_dir):
        for item in scan_file(path):
            item["score"] += finding_path_bias(path, repo_dir)
            findings.append(item)

    findings = [item for item in findings if item["email"].lower() not in BLACKLIST]
    default_route = owner_default_route(repo)
    if not findings:
        if default_route:
            return default_route
        raise RuntimeError("未在仓库内发现可用于漏洞/CVE 提交的邮箱")

    findings.sort(key=lambda item: (-item["score"], item["source_file"], item["source_line"]))
    best = findings[0]
    best_source_file = str(best.get("source_file", "")).strip()
    best_is_third_party = any(part in THIRD_PARTY_ROOT_PARTS for part in Path(best_source_file).parts)
    if default_route and best_is_third_party:
        return default_route
    if best["score"] < 20:
        if default_route:
            return default_route
        raise RuntimeError("发现邮箱，但缺少足够的安全披露上下文，拒绝作为自动路由结果")

    confidence = min(0.99, max(0.20, best["score"] / 140.0))
    return {
        "ok": True,
        "checked_at": now_iso(),
        "repo": repo,
        "framework": framework_label(repo),
        "recipient_email": best["email"],
        "source_file": best["source_file"],
        "source_line": best["source_line"],
        "source_excerpt": best["source_excerpt"],
        "confidence": round(confidence, 2),
        "alternatives": findings[1:6],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Discover framework-specific security disclosure email from repo docs")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--repo-dir", required=True)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    repo_dir = Path(args.repo_dir).expanduser().resolve()
    if not repo_dir.exists():
        print(f"repo_dir 不存在: {repo_dir}", file=sys.stderr)
        return 1

    try:
        route = choose_route(args.repo.strip(), repo_dir)
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.write_text(json.dumps(route, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(route, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
