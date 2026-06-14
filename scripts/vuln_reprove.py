#!/opt/homebrew/bin/python3
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


class ReproveError(RuntimeError):
    pass


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def load_json(path: Path) -> Dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReproveError(f"proof 文件不是合法 JSON: {path}") from exc


def normalize_severity(value: str) -> str:
    body = (value or "").strip().lower()
    if any(token in body for token in ("critical", "严重", "致命")):
        return "critical"
    if any(token in body for token in ("high", "高危")):
        return "high"
    if any(token in body for token in ("medium", "moderate", "中危")):
        return "medium"
    if any(token in body for token in ("low", "低危")):
        return "low"
    return "unknown"


def is_live_required(severity: str) -> bool:
    return severity in {"critical", "high"}


def vuln_file_for(proof_file: Path) -> Path:
    stem = proof_file.name
    if stem.endswith(".proof.json"):
        return proof_file.with_name(stem[: -len(".proof.json")] + ".md")
    raise ReproveError(f"无法从 proof 文件推断漏洞文件: {proof_file}")


def result_file_for(proof_file: Path) -> Path:
    stem = proof_file.name
    if stem.endswith(".proof.json"):
        return proof_file.with_name(stem[: -len(".proof.json")] + ".proof.result.json")
    raise ReproveError(f"无法从 proof 文件推断结果文件: {proof_file}")


def ensure_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def ensure_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


def normalize_command_spec(spec: Any) -> Tuple[Dict[str, Any], bool]:
    changed = False
    if isinstance(spec, dict):
        normalized = dict(spec)
    else:
        normalized = {"shell": ensure_text(spec)}
        changed = True

    shell = ensure_text(normalized.get("shell")).strip()
    if not shell:
        alias = ensure_text(normalized.get("command")).strip()
        if alias:
            normalized["shell"] = alias
            shell = alias
            changed = True
    if ensure_text(normalized.get("command")).strip() and shell == ensure_text(normalized.get("command")).strip():
        normalized.pop("command", None)
        changed = True
    return normalized, changed


def normalize_proof_data(proof: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    normalized = dict(proof)
    changed = False
    commands = ensure_list(proof.get("commands"))
    normalized_commands: List[Dict[str, Any]] = []
    for spec in commands:
        normalized_spec, spec_changed = normalize_command_spec(spec)
        normalized_commands.append(normalized_spec)
        changed = changed or spec_changed
    if normalized.get("commands") != normalized_commands:
        normalized["commands"] = normalized_commands
        changed = True
    return normalized, changed


def load_and_prepare_proof(proof_file: Path, normalize: bool = False) -> Tuple[Dict[str, Any], bool]:
    proof = load_json(proof_file)
    normalized, changed = normalize_proof_data(proof)

    commands = ensure_list(normalized.get("commands"))
    if not commands:
        raise ReproveError(f"{proof_file.name} 未定义 commands")

    for spec in commands:
        shell = ensure_text(spec.get("shell")).strip()
        if not shell:
            raise ReproveError("proof.json 中存在缺少 shell 的命令")

    severity = normalize_severity(ensure_text(normalized.get("severity")))
    validation_type = ensure_text(normalized.get("validation_type")).strip().lower() or "unknown"
    if is_live_required(severity) and validation_type != "live":
        raise ReproveError(f"{proof_file.name} 的高危/严重漏洞未标记为 live 验证")

    if normalize and changed:
        proof_file.write_text(json.dumps(normalized, ensure_ascii=False, indent=2), encoding="utf-8")
    return normalized, changed


def trim_output(text: str, limit: int = 5000) -> str:
    value = text or ""
    if len(value) <= limit:
        return value
    return value[:limit].rstrip() + "\n..."


def resolve_path(ref: str, report_dir: Path, repo_dir: Path, cwd: Path) -> Path:
    candidate = Path(ref).expanduser()
    if candidate.is_absolute():
        return candidate
    for base in (cwd, report_dir, repo_dir):
        path = (base / candidate).resolve()
        if path.exists():
            return path
    return (cwd / candidate).resolve()


def choose_workdir(raw: str, repo_dir: Path, report_dir: Path) -> Path:
    value = (raw or "repo").strip()
    if value in {"repo", ".", ""}:
        return repo_dir
    if value == "report":
        return report_dir
    path = Path(value).expanduser()
    if path.is_absolute():
        return path
    report_candidate = (report_dir / path).resolve()
    if report_candidate.exists():
        return report_candidate
    return (repo_dir / path).resolve()


def run_shell(command: str, cwd: Path, timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-lc", command],
        cwd=str(cwd),
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def coerce_matchers(raw: Any) -> List[Dict[str, Any]]:
    matchers: List[Dict[str, Any]] = []
    for item in ensure_list(raw):
        if isinstance(item, dict):
            matchers.append(item)
        else:
            matchers.append({"type": "contains", "value": ensure_text(item)})
    return matchers


def _value_list(value: Any) -> List[str]:
    items = ensure_list(value)
    return [ensure_text(item) for item in items if ensure_text(item)]


def evaluate_matcher(
    matcher: Dict[str, Any],
    combined_output: str,
    exit_code: int,
    report_dir: Path,
    repo_dir: Path,
    cwd: Path,
) -> Dict[str, Any]:
    matcher_type = ensure_text(matcher.get("type")).strip().lower() or "contains"
    values = _value_list(matcher.get("value"))
    passed = False
    detail = ""

    if matcher_type == "contains":
        passed = bool(values) and all(value in combined_output for value in values)
        detail = f"输出需包含: {values}"
    elif matcher_type == "not_contains":
        passed = all(value not in combined_output for value in values)
        detail = f"输出不得包含: {values}"
    elif matcher_type == "regex":
        passed = bool(values) and all(re.search(value, combined_output, re.MULTILINE) for value in values)
        detail = f"输出需匹配正则: {values}"
    elif matcher_type == "not_regex":
        passed = all(not re.search(value, combined_output, re.MULTILINE) for value in values)
        detail = f"输出不得匹配正则: {values}"
    elif matcher_type == "exit_code":
        expected = [int(value) for value in values] if values else [0]
        passed = exit_code in expected
        detail = f"退出码需属于: {expected}"
    elif matcher_type == "file_exists":
        paths = [resolve_path(value, report_dir, repo_dir, cwd) for value in values]
        passed = bool(paths) and all(path.exists() for path in paths)
        detail = f"文件需存在: {[str(path) for path in paths]}"
    elif matcher_type == "file_contains":
        path_value = ensure_text(matcher.get("path"))
        search_values = _value_list(matcher.get("value"))
        if path_value and search_values:
            path = resolve_path(path_value, report_dir, repo_dir, cwd)
            content = path.read_text(encoding="utf-8", errors="ignore") if path.exists() else ""
            passed = path.exists() and all(value in content for value in search_values)
            detail = f"文件 {path} 需包含: {search_values}"
        else:
            detail = "file_contains 缺少 path 或 value"
    else:
        detail = f"未知 matcher 类型: {matcher_type}"

    return {
        "type": matcher_type,
        "value": matcher.get("value"),
        "path": matcher.get("path"),
        "passed": passed,
        "detail": detail,
    }


def evaluate_matchers(
    raw_matchers: Any,
    combined_output: str,
    exit_code: int,
    report_dir: Path,
    repo_dir: Path,
    cwd: Path,
) -> List[Dict[str, Any]]:
    return [
        evaluate_matcher(matcher, combined_output, exit_code, report_dir, repo_dir, cwd)
        for matcher in coerce_matchers(raw_matchers)
    ]


def summarize_evidence(refs: Sequence[str], report_dir: Path, repo_dir: Path, cwd: Path) -> Tuple[List[Dict[str, Any]], List[str]]:
    items: List[Dict[str, Any]] = []
    missing: List[str] = []
    seen: set[str] = set()
    for ref in refs:
        value = ensure_text(ref).strip()
        if not value or value in seen:
            continue
        seen.add(value)
        path = resolve_path(value, report_dir, repo_dir, cwd)
        exists = path.exists()
        item = {
            "ref": value,
            "resolved_path": str(path),
            "exists": exists,
            "size": path.stat().st_size if exists else 0,
        }
        if not exists:
            missing.append(value)
        items.append(item)
    return items, missing


def evaluate_command(
    spec: Dict[str, Any],
    report_dir: Path,
    repo_dir: Path,
    inherited_evidence: Sequence[str],
) -> Dict[str, Any]:
    spec, _ = normalize_command_spec(spec)
    shell = ensure_text(spec.get("shell"))
    if not shell:
        raise ReproveError("proof.json 中存在缺少 shell 的命令")

    cwd = choose_workdir(ensure_text(spec.get("working_dir")), repo_dir, report_dir)
    timeout_seconds = int(spec.get("timeout_seconds") or 120)
    started = time.time()
    proc = run_shell(shell, cwd, timeout_seconds)
    duration = round(time.time() - started, 3)

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    combined_output = stdout
    if stderr:
        combined_output = f"{combined_output}\n[stderr]\n{stderr}".strip()
    combined_output = combined_output.strip()

    matcher_results = evaluate_matchers(
        spec.get("expected_matchers"),
        combined_output,
        proc.returncode,
        report_dir,
        repo_dir,
        cwd,
    )
    evidence_refs = [
        ensure_text(item)
        for item in ensure_list(spec.get("evidence_files")) + list(inherited_evidence)
        if ensure_text(item).strip()
    ]
    evidence_items, missing_evidence = summarize_evidence(evidence_refs, report_dir, repo_dir, cwd)

    passed = proc.returncode == 0 and all(item.get("passed") for item in matcher_results) and not missing_evidence
    return {
        "name": ensure_text(spec.get("name")) or shell.splitlines()[0][:80],
        "phase": ensure_text(spec.get("phase")).strip(),
        "shell": shell,
        "working_dir": str(cwd),
        "timeout_seconds": timeout_seconds,
        "exit_code": proc.returncode,
        "duration_seconds": duration,
        "stdout_excerpt": trim_output(stdout),
        "stderr_excerpt": trim_output(stderr),
        "combined_output_excerpt": trim_output(combined_output),
        "_combined_output": combined_output,
        "expected_matchers": matcher_results,
        "evidence_files": evidence_items,
        "missing_evidence_files": missing_evidence,
        "passed": passed,
    }


def evaluate_proof_matchers(
    raw_matchers: Any,
    command_results: Sequence[Dict[str, Any]],
    report_dir: Path,
    repo_dir: Path,
) -> List[Dict[str, Any]]:
    groups = ensure_list(raw_matchers)
    if not groups:
        return []

    phase_groups = [
        item
        for item in groups
        if isinstance(item, dict) and ensure_text(item.get("phase")).strip() and item.get("matchers") is not None
    ]
    if len(phase_groups) != len(groups):
        aggregate_output = "\n\n".join(
            item.get("_combined_output", "") for item in command_results if item.get("_combined_output")
        )
        exit_code = next((int(item.get("exit_code", 0)) for item in command_results if int(item.get("exit_code", 0)) != 0), 0)
        return evaluate_matchers(raw_matchers, aggregate_output, exit_code, report_dir, repo_dir, report_dir)

    results: List[Dict[str, Any]] = []
    for group in phase_groups:
        phase = ensure_text(group.get("phase")).strip()
        phase_results = [item for item in command_results if ensure_text(item.get("phase")).strip() == phase]
        if not phase_results:
            results.append(
                {
                    "type": "phase",
                    "value": group.get("matchers"),
                    "path": None,
                    "phase": phase,
                    "passed": False,
                    "detail": f"未找到 phase={phase} 的命令输出",
                }
            )
            continue

        phase_output = "\n\n".join(
            item.get("_combined_output", "") for item in phase_results if item.get("_combined_output")
        )
        phase_exit_code = next(
            (int(item.get("exit_code", 0)) for item in phase_results if int(item.get("exit_code", 0)) != 0),
            0,
        )
        matcher_results = evaluate_matchers(
            group.get("matchers"),
            phase_output,
            phase_exit_code,
            report_dir,
            repo_dir,
            report_dir,
        )
        for matcher in matcher_results:
            matcher["phase"] = phase
        results.extend(matcher_results)
    return results


def evaluate_proof(proof_file: Path, report_dir: Path, repo_dir: Path) -> Dict[str, Any]:
    proof, changed = load_and_prepare_proof(proof_file, normalize=True)
    vuln_file = vuln_file_for(proof_file)
    if not vuln_file.exists():
        raise ReproveError(f"缺少漏洞文件: {vuln_file}")

    severity = normalize_severity(ensure_text(proof.get("severity")))
    validation_type = ensure_text(proof.get("validation_type")).strip().lower() or "unknown"
    commands = ensure_list(proof.get("commands"))

    inherited_evidence = [ensure_text(item) for item in ensure_list(proof.get("evidence_files"))]
    command_results_internal = [
        evaluate_command(spec if isinstance(spec, dict) else {"shell": ensure_text(spec)}, report_dir, repo_dir, inherited_evidence)
        for spec in commands
    ]
    proof_matchers = evaluate_proof_matchers(
        proof.get("expected_matchers"),
        command_results_internal,
        report_dir,
        repo_dir,
    )
    all_evidence_refs = list(inherited_evidence)
    for item in command_results_internal:
        all_evidence_refs.extend(entry.get("ref", "") for entry in item.get("evidence_files", []))
    evidence_items, missing_evidence = summarize_evidence(all_evidence_refs, report_dir, repo_dir, report_dir)

    failure_reasons: List[str] = []
    for item in command_results_internal:
        if not item.get("passed"):
            failure_reasons.append(f"命令失败: {item.get('name')}")
    for matcher in proof_matchers:
        if not matcher.get("passed"):
            failure_reasons.append(f"全局判定未命中: {matcher.get('detail')}")
    if missing_evidence:
        failure_reasons.append(f"缺少证据文件: {', '.join(missing_evidence)}")

    passed = not failure_reasons
    command_results = []
    for item in command_results_internal:
        persisted = dict(item)
        persisted.pop("_combined_output", None)
        command_results.append(persisted)
    result = {
        "proof_file": str(proof_file),
        "vuln_file": str(vuln_file),
        "vuln_id": ensure_text(proof.get("vuln_id")) or vuln_file.stem,
        "title": ensure_text(proof.get("title")) or vuln_file.stem,
        "severity": ensure_text(proof.get("severity")),
        "normalized_severity": severity,
        "validation_type": validation_type,
        "checked_at": now_iso(),
        "passed": passed,
        "summary": ensure_text(proof.get("summary")),
        "commands": command_results,
        "proof_matchers": proof_matchers,
        "evidence_files": evidence_items,
        "missing_evidence_files": missing_evidence,
        "failure_reasons": failure_reasons,
        "proof_normalized": changed,
    }

    result_path = result_file_for(proof_file)
    result_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    result["result_file"] = str(result_path)
    return result


def validate_report(report_dir: Path, repo_dir: Path, normalize: bool = False) -> Dict[str, Any]:
    vuln_files = find_vuln_files(report_dir)
    if not vuln_files:
        raise ReproveError("未找到任何 VULN 文件")

    validation_failures: List[str] = []
    validated_vulns: List[str] = []
    normalized_proofs: List[str] = []

    for vuln_file in vuln_files:
        proof_file = vuln_file.with_name(vuln_file.stem + ".proof.json")
        if not proof_file.exists():
            validation_failures.append(f"{vuln_file.name}: 缺少 proof.json")
            continue
        try:
            _, changed = load_and_prepare_proof(proof_file, normalize=normalize)
            validated_vulns.append(vuln_file.stem)
            if changed:
                normalized_proofs.append(proof_file.name)
        except Exception as exc:
            validation_failures.append(f"{vuln_file.name}: {exc}")

    return {
        "ok": not validation_failures,
        "checked_at": now_iso(),
        "report_dir": str(report_dir),
        "repo_dir": str(repo_dir),
        "validated_vulns": validated_vulns,
        "normalized_proofs": normalized_proofs,
        "verification_failures": validation_failures,
        "failed_vulns": validation_failures,
    }


def find_vuln_files(report_dir: Path) -> List[Path]:
    vulns_dir = report_dir / "vulns"
    if vulns_dir.exists():
        return sorted(vulns_dir.glob("VULN-*.md"))
    return sorted(report_dir.glob("VULN-*.md"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Execute vulnerability proof files and persist reproduction results")
    ap.add_argument("--report-dir", required=True)
    ap.add_argument("--repo-dir", required=True)
    ap.add_argument("--summary-out", default="")
    ap.add_argument("--validate-only", action="store_true")
    ap.add_argument("--normalize", action="store_true")
    args = ap.parse_args()

    report_dir = Path(args.report_dir).expanduser().resolve()
    repo_dir = Path(args.repo_dir).expanduser().resolve()
    if not report_dir.exists():
        print(f"report_dir 不存在: {report_dir}", file=sys.stderr)
        return 1
    if not repo_dir.exists():
        print(f"repo_dir 不存在: {repo_dir}", file=sys.stderr)
        return 1

    vuln_files = find_vuln_files(report_dir)
    if not vuln_files:
        print("未找到任何 VULN 文件", file=sys.stderr)
        return 1

    summary_path = Path(args.summary_out).expanduser() if args.summary_out else report_dir / "reprove_summary.json"
    if args.validate_only:
        try:
            summary = validate_report(report_dir, repo_dir, normalize=args.normalize)
        except Exception as exc:
            print(str(exc), file=sys.stderr)
            return 1
        summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0 if summary.get("ok") else 1

    verification_failures: List[str] = []
    results: List[Dict[str, Any]] = []
    for vuln_file in vuln_files:
        proof_file = vuln_file.with_name(vuln_file.stem + ".proof.json")
        if not proof_file.exists():
            verification_failures.append(f"{vuln_file.name}: 缺少 proof.json")
            continue
        try:
            result = evaluate_proof(proof_file, report_dir, repo_dir)
            results.append(result)
            if not result.get("passed"):
                verification_failures.extend(
                    [f"{vuln_file.name}: {reason}" for reason in result.get("failure_reasons", [])]
                    or [f"{vuln_file.name}: 未通过复验"]
                )
        except Exception as exc:
            verification_failures.append(f"{vuln_file.name}: {exc}")

    summary = {
        "ok": True,
        "checked_at": now_iso(),
        "report_dir": str(report_dir),
        "repo_dir": str(repo_dir),
        "results": [
            {
                "vuln_id": item.get("vuln_id"),
                "title": item.get("title"),
                "severity": item.get("severity"),
                "validation_type": item.get("validation_type"),
                "passed": item.get("passed"),
                "result_file": item.get("result_file"),
            }
            for item in results
        ],
        "passed_vulns": [item.get("vuln_id") for item in results if item.get("passed")],
        "rejected_vulns": [item.get("vuln_id") for item in results if not item.get("passed")],
        "verification_failures": verification_failures,
        "failed_vulns": verification_failures,
    }
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
