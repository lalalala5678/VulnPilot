#!/opt/homebrew/bin/python3
from __future__ import annotations

import json
import os
from pathlib import Path

def _workspace_root() -> Path:
    configured = os.getenv('VULNPILOT_WORKSPACE') or os.getenv('OPENCLAW_WORKSPACE')
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[1]


WORKSPACE = _workspace_root()
LATEST = WORKSPACE / 'state' / 'watchdog' / 'runtime' / 'latest.json'
EVENTS_DIR = WORKSPACE / 'state' / 'watchdog' / 'runtime'


def main() -> int:
    issues = []
    if not LATEST.exists():
        issues.append('missing latest.json')
    else:
        payload = json.loads(LATEST.read_text())
        if not payload.get('heartbeat_at'):
            issues.append('missing heartbeat_at')
        if not payload.get('job_id'):
            issues.append('missing job_id')
    event_logs = sorted(EVENTS_DIR.glob('watchdog-*.jsonl'))
    if not event_logs:
        issues.append('missing watchdog jsonl events')
    if issues:
        print('WATCHDOG_UPGRADE_CHECK_FAILED')
        print(json.dumps({'issues': issues}, ensure_ascii=False))
        return 1
    print('WATCHDOG_UPGRADE_CHECK_OK')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
