#!/usr/bin/env python3
import argparse
import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Any, Dict

def _workspace_root() -> Path:
    configured = os.getenv('VULNPILOT_WORKSPACE') or os.getenv('OPENCLAW_WORKSPACE')
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[2]


WORKSPACE = _workspace_root()
STATE = WORKSPACE / 'state' / 'vuln_pipeline' / 'status_summary.json'


def safe(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return ''


def load_status() -> Dict[str, Any]:
    if STATE.exists():
        try:
            return json.loads(STATE.read_text())
        except Exception:
            return {}
    return {}


def collect_context(goal: str = '', repo: str = '', target_kind: str = '', notes: str = '') -> Dict[str, Any]:
    status = load_status()
    active_repo = repo or status.get('active_repo') or ''
    active_target_kind = target_kind or status.get('active_target_kind') or ''
    return {
        'goal': goal or 'GitHub target scouting / repository intelligence collection',
        'repo': active_repo,
        'target_kind': active_target_kind,
        'notes': notes,
        'workspace': str(WORKSPACE),
        'cwd': os.getcwd(),
        'os': platform.platform(),
        'shell': os.environ.get('SHELL', ''),
        'user': os.environ.get('USER', ''),
        'gh_auth_user': safe(['gh', 'api', 'user', '--jq', '.login']),
        'git_remote': safe(['git', 'remote', '-v']).splitlines()[:4],
        'pipeline': {
            'active_run_id': status.get('active_run_id', ''),
            'active_stage': status.get('active_stage', ''),
            'active_status': status.get('active_status', ''),
            'open_run_ids': status.get('open_run_ids', []),
        },
    }


def render_markdown(ctx: Dict[str, Any]) -> str:
    lines = [
        '# GitHub MCP execution context',
        '',
        f"- goal: {ctx.get('goal','')}",
        f"- repo: {ctx.get('repo','')}",
        f"- target_kind: {ctx.get('target_kind','')}",
        f"- notes: {ctx.get('notes','')}",
        f"- workspace: {ctx.get('workspace','')}",
        f"- cwd: {ctx.get('cwd','')}",
        f"- os: {ctx.get('os','')}",
        f"- shell: {ctx.get('shell','')}",
        f"- user: {ctx.get('user','')}",
        f"- gh_auth_user: {ctx.get('gh_auth_user','')}",
        f"- active_run_id: {ctx.get('pipeline',{}).get('active_run_id','')}",
        f"- active_stage: {ctx.get('pipeline',{}).get('active_stage','')}",
        f"- active_status: {ctx.get('pipeline',{}).get('active_status','')}",
        '',
        '## git_remotes',
    ]
    for line in ctx.get('git_remote', []):
        lines.append(f'- {line}')
    return '\n'.join(lines) + '\n'


def main() -> None:
    ap = argparse.ArgumentParser(description='Emit GitHub MCP execution context.')
    ap.add_argument('--goal', default='')
    ap.add_argument('--repo', default='')
    ap.add_argument('--target-kind', default='')
    ap.add_argument('--notes', default='')
    ap.add_argument('--format', choices=['json', 'markdown'], default='json')
    ap.add_argument('--write', default='')
    args = ap.parse_args()
    ctx = collect_context(goal=args.goal, repo=args.repo, target_kind=args.target_kind, notes=args.notes)
    output = json.dumps(ctx, ensure_ascii=False, indent=2) if args.format == 'json' else render_markdown(ctx)
    if args.write:
        p = Path(args.write).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(output + ('' if output.endswith('\n') else '\n'), encoding='utf-8')
    print(output)

if __name__ == '__main__':
    main()
