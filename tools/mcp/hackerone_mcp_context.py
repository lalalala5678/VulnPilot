#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Any, Dict

from hackerone_api import get_h1_credentials, has_h1_credentials

def _workspace_root() -> Path:
    configured = os.getenv('VULNPILOT_WORKSPACE') or os.getenv('OPENCLAW_WORKSPACE')
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[2]


WORKSPACE = _workspace_root()
STATE = WORKSPACE / 'state' / 'vuln_pipeline' / 'status_summary.json'


def _safe(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return ''



def _load_status() -> Dict[str, Any]:
    if STATE.exists():
        try:
            return json.loads(STATE.read_text())
        except Exception:
            return {}
    return {}



def collect_context(goal: str = '', repo: str = '', target_kind: str = '', program_handle: str = '', notes: str = '') -> Dict[str, Any]:
    status = _load_status()
    username, _token = get_h1_credentials()
    active_repo = repo or status.get('active_repo') or ''
    active_target_kind = target_kind or status.get('active_target_kind') or ''
    return {
        'goal': goal or 'HackerOne program intelligence / disclosure route evaluation',
        'repo': active_repo,
        'target_kind': active_target_kind,
        'program_handle': program_handle,
        'notes': notes,
        'workspace': str(WORKSPACE),
        'cwd': os.getcwd(),
        'os': platform.platform(),
        'shell': os.environ.get('SHELL', ''),
        'user': os.environ.get('USER', ''),
        'hackerone_username': username,
        'hackerone_authenticated': has_h1_credentials(),
        'git_remote': _safe(['git', 'remote', '-v']).splitlines()[:4],
        'pipeline': {
            'active_run_id': status.get('active_run_id', ''),
            'active_stage': status.get('active_stage', ''),
            'active_status': status.get('active_status', ''),
            'open_run_ids': status.get('open_run_ids', []),
        },
    }



def render_markdown(ctx: Dict[str, Any]) -> str:
    lines = [
        '# HackerOne MCP execution context',
        '',
        f"- goal: {ctx.get('goal', '')}",
        f"- repo: {ctx.get('repo', '')}",
        f"- target_kind: {ctx.get('target_kind', '')}",
        f"- program_handle: {ctx.get('program_handle', '')}",
        f"- notes: {ctx.get('notes', '')}",
        f"- workspace: {ctx.get('workspace', '')}",
        f"- cwd: {ctx.get('cwd', '')}",
        f"- os: {ctx.get('os', '')}",
        f"- shell: {ctx.get('shell', '')}",
        f"- user: {ctx.get('user', '')}",
        f"- hackerone_username: {ctx.get('hackerone_username', '')}",
        f"- hackerone_authenticated: {ctx.get('hackerone_authenticated', False)}",
        f"- active_run_id: {ctx.get('pipeline', {}).get('active_run_id', '')}",
        f"- active_stage: {ctx.get('pipeline', {}).get('active_stage', '')}",
        f"- active_status: {ctx.get('pipeline', {}).get('active_status', '')}",
        '',
        '## git_remotes',
    ]
    for line in ctx.get('git_remote', []):
        lines.append(f'- {line}')
    return '\n'.join(lines) + '\n'



def main() -> None:
    parser = argparse.ArgumentParser(description='Emit HackerOne MCP execution context.')
    parser.add_argument('--goal', default='')
    parser.add_argument('--repo', default='')
    parser.add_argument('--target-kind', default='')
    parser.add_argument('--program-handle', default='')
    parser.add_argument('--notes', default='')
    parser.add_argument('--format', choices=['json', 'markdown'], default='json')
    parser.add_argument('--write', default='')
    args = parser.parse_args()

    ctx = collect_context(
        goal=args.goal,
        repo=args.repo,
        target_kind=args.target_kind,
        program_handle=args.program_handle,
        notes=args.notes,
    )
    output = json.dumps(ctx, ensure_ascii=False, indent=2) if args.format == 'json' else render_markdown(ctx)
    if args.write:
        path = Path(args.write).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(output + ('' if output.endswith('\n') else '\n'), encoding='utf-8')
    print(output)


if __name__ == '__main__':
    main()
