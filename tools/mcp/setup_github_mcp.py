#!/usr/bin/env python3
import argparse, json, os
from pathlib import Path
from typing import Any

HOME = Path.home()
CURSOR_MCP = HOME / '.cursor' / 'mcp.json'
MCPORTER_CONFIG = HOME / '.mcporter' / 'mcporter.json'
REMOTE_URL = 'https://api.githubcopilot.com/mcp/'
READONLY_URL = 'https://api.githubcopilot.com/mcp/readonly'
DOCKER_IMAGE = 'ghcr.io/github/github-mcp-server'


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def write_json(path: Path, obj: Any) -> None:
    ensure_parent(path)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def build_cursor_entry(mode: str, token: str, readonly: bool):
    url = READONLY_URL if readonly else REMOTE_URL
    if mode == 'remote':
        return {'url': url, 'headers': {'Authorization': f'Bearer {token}'}}
    return {
        'command': 'docker',
        'args': ['run', '-i', '--rm', '-e', 'GITHUB_PERSONAL_ACCESS_TOKEN', DOCKER_IMAGE],
        'env': {'GITHUB_PERSONAL_ACCESS_TOKEN': token},
    }


def patch_cursor(token: str, mode: str, readonly: bool) -> str:
    obj = {'mcpServers': {'github': build_cursor_entry(mode, token, readonly)}}
    write_json(CURSOR_MCP, obj)
    return str(CURSOR_MCP)


def patch_mcporter(token: str, readonly: bool) -> str:
    obj = {
        'mcpServers': {
            'github': {
                'url': READONLY_URL if readonly else REMOTE_URL,
                'headers': {'Authorization': f'Bearer {token}'},
            }
        }
    }
    write_json(MCPORTER_CONFIG, obj)
    return str(MCPORTER_CONFIG)


def main() -> None:
    ap = argparse.ArgumentParser(description='Configure GitHub MCP for Cursor and mcporter.')
    ap.add_argument('--token', default=os.environ.get('GITHUB_PERSONAL_ACCESS_TOKEN') or os.environ.get('GITHUB_PAT') or '')
    ap.add_argument('--mode', choices=['remote', 'docker'], default='remote')
    ap.add_argument('--readonly', action='store_true')
    ap.add_argument('--targets', default='cursor,mcporter')
    args = ap.parse_args()
    token = args.token.strip()
    if not token:
        raise SystemExit('missing GitHub token: pass --token or export GITHUB_PERSONAL_ACCESS_TOKEN')
    touched = {}
    targets = {x.strip() for x in args.targets.split(',') if x.strip()}
    if 'cursor' in targets:
        touched['cursor'] = patch_cursor(token, args.mode, args.readonly)
    if 'mcporter' in targets:
        touched['mcporter'] = patch_mcporter(token, args.readonly)
    print(json.dumps({'ok': True, 'targets': sorted(targets), 'mode': args.mode, 'readonly': args.readonly, 'touched': touched}, ensure_ascii=False, indent=2))

if __name__ == '__main__':
    main()
