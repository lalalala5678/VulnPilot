#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any, Dict

HOME = Path.home()
def _workspace_root() -> Path:
    configured = os.getenv('VULNPILOT_WORKSPACE') or os.getenv('OPENCLAW_WORKSPACE')
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[2]


WORKSPACE = _workspace_root()
SERVER_PATH = WORKSPACE / 'tools' / 'mcp' / 'hackerone_mcp_server.py'
CURSOR_MCP = HOME / '.cursor' / 'mcp.json'
MCPORTER_CONFIG = HOME / '.mcporter' / 'mcporter.json'
OPENCLAW_CONFIG = HOME / '.openclaw' / 'openclaw.json'



def _ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)



def _load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return default



def _write_json(path: Path, payload: Any) -> None:
    _ensure_parent(path)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')



def _server_entry(python_bin: str, username: str, token: str) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        'command': python_bin,
        'args': [str(SERVER_PATH)],
    }
    env: Dict[str, str] = {}
    if username:
        env['HACKERONE_API_USERNAME'] = username
    if token:
        env['HACKERONE_API_TOKEN'] = token
    if env:
        entry['env'] = env
    return entry



def patch_cursor(entry: Dict[str, Any]) -> str:
    payload = _load_json(CURSOR_MCP, {})
    if not isinstance(payload, dict):
        payload = {}
    mcp_servers = payload.setdefault('mcpServers', {})
    if not isinstance(mcp_servers, dict):
        payload['mcpServers'] = {}
        mcp_servers = payload['mcpServers']
    mcp_servers['hackerone'] = entry
    _write_json(CURSOR_MCP, payload)
    return str(CURSOR_MCP)



def patch_mcporter(entry: Dict[str, Any]) -> str:
    payload = _load_json(MCPORTER_CONFIG, {})
    if not isinstance(payload, dict):
        payload = {}
    mcp_servers = payload.setdefault('mcpServers', {})
    if not isinstance(mcp_servers, dict):
        payload['mcpServers'] = {}
        mcp_servers = payload['mcpServers']
    mcp_servers['hackerone'] = entry
    _write_json(MCPORTER_CONFIG, payload)
    return str(MCPORTER_CONFIG)



def patch_openclaw(entry: Dict[str, Any]) -> str:
    payload = _load_json(OPENCLAW_CONFIG, {})
    if not isinstance(payload, dict):
        raise SystemExit(f'OpenClaw config is not a JSON object: {OPENCLAW_CONFIG}')
    plugins = payload.setdefault('plugins', {})
    if not isinstance(plugins, dict):
        raise SystemExit('openclaw.json.plugins is not an object')
    entries = plugins.setdefault('entries', {})
    if not isinstance(entries, dict):
        raise SystemExit('openclaw.json.plugins.entries is not an object')
    acpx = entries.setdefault('acpx', {})
    if not isinstance(acpx, dict):
        raise SystemExit('openclaw.json.plugins.entries.acpx is not an object')
    acpx['enabled'] = True
    config = acpx.setdefault('config', {})
    if not isinstance(config, dict):
        raise SystemExit('openclaw.json.plugins.entries.acpx.config is not an object')
    mcp_servers = config.setdefault('mcpServers', {})
    if not isinstance(mcp_servers, dict):
        raise SystemExit('openclaw.json.plugins.entries.acpx.config.mcpServers is not an object')
    mcp_servers['hackerone'] = entry
    _write_json(OPENCLAW_CONFIG, payload)
    return str(OPENCLAW_CONFIG)



def main() -> None:
    parser = argparse.ArgumentParser(description='Configure local HackerOne MCP server for Cursor, mcporter, and OpenClaw.')
    parser.add_argument('--python', default='python3')
    parser.add_argument('--username', default=os.environ.get('HACKERONE_API_USERNAME', ''))
    parser.add_argument('--token', default=os.environ.get('HACKERONE_API_TOKEN', ''))
    parser.add_argument('--targets', default='openclaw,mcporter,cursor')
    args = parser.parse_args()

    entry = _server_entry(args.python, args.username.strip(), args.token.strip())
    touched: Dict[str, str] = {}
    targets = {item.strip() for item in args.targets.split(',') if item.strip()}
    if 'cursor' in targets:
        touched['cursor'] = patch_cursor(entry)
    if 'mcporter' in targets:
        touched['mcporter'] = patch_mcporter(entry)
    if 'openclaw' in targets:
        touched['openclaw'] = patch_openclaw(entry)

    print(json.dumps({
        'ok': True,
        'server_path': str(SERVER_PATH),
        'targets': sorted(targets),
        'touched': touched,
        'entry': entry,
        'notes': [
            'Credentials are preferably loaded from environment variables or state/vuln_pipeline/config.json.',
            'Restart consumers such as Cursor or OpenClaw gateway if they cache MCP configuration.',
        ],
    }, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
