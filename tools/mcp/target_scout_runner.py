#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import re
import time
import subprocess
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

def _workspace_root() -> Path:
    configured = os.getenv('VULNPILOT_WORKSPACE') or os.getenv('OPENCLAW_WORKSPACE')
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[2]


WORKSPACE = _workspace_root()
EXCLUSIONS = WORKSPACE / 'state' / 'vuln_pipeline' / 'target_repo_exclusions.json'
REPORTS = WORKSPACE / 'reports'
STATE = WORKSPACE / 'state' / 'vuln_pipeline' / 'state.json'
CONFIG = WORKSPACE / 'state' / 'vuln_pipeline' / 'config.json'
MEMORY_FILE = WORKSPACE / 'MEMORY.md'
OUT = WORKSPACE / 'state' / 'vuln_pipeline' / 'latest_target_scout_summary.txt'
LOG_DIR = WORKSPACE / 'state' / 'vuln_pipeline' / 'target_scout'
RUNS_JSONL = LOG_DIR / 'runs.jsonl'
LATEST_JSON = LOG_DIR / 'latest.json'

GITHUB_SEARCH_QUERIES = [
    'ruoyi OR 若依 stars:>500 archived:false',
    'RuoYi stars:>500 archived:false',
    'jeecgboot OR jeecg-boot stars:>500 archived:false',
    'mall admin springboot vue stars:>500 archived:false',
    '管理后台 springboot vue stars:>500 archived:false',
    '低代码 springboot vue stars:>500 archived:false',
    '政企 oa workflow springboot stars:>100 archived:false',
    'OA workflow java vue stars:>200 archived:false',
    'permission rbac springboot vue admin stars:>500 archived:false',
    'topic:developer-platform stars:>3000 archived:false',
    'topic:headless-cms stars:>3000 archived:false',
    'topic:web-framework stars:>5000 archived:false',
    'topic:web-app stars:>5000 archived:false',
    'topic:federation stars:>3000 archived:false',
    'topic:cms stars:>2000 archived:false',
    'topic:dashboard stars:>2000 archived:false',
    'topic:admin-dashboard stars:>1000 archived:false',
    'topic:backend stars:>3000 archived:false',
    'topic:api-gateway stars:>2000 archived:false',
    'topic:identity stars:>1000 archived:false',
    'topic:authorization stars:>1000 archived:false',
    'topic:collaboration stars:>2000 archived:false',
    'topic:project-management stars:>2000 archived:false',
    'topic:knowledge-base stars:>1000 archived:false',
    'topic:no-code stars:>1000 archived:false',
    'topic:low-code stars:>1000 archived:false',
    'topic:workflow stars:>2000 archived:false',
    'topic:automation stars:>3000 archived:false',
    'topic:observability stars:>3000 archived:false',
    'topic:analytics stars:>3000 archived:false',
    'topic:feature-flags stars:>1000 archived:false',
    'topic:payment stars:>1000 archived:false',
    'topic:ecommerce stars:>2000 archived:false',
    'topic:multi-tenant stars:>500 archived:false',
]
DOMESTIC_ENTERPRISE_TARGET_SEEDS = [
    'yangzongzhuan/RuoYi',
    'yangzongzhuan/RuoYi-Vue',
    'dromara/RuoYi-Vue-Plus',
    'dromara/RuoYi-Cloud-Plus',
    'jeecgboot/JeecgBoot',
    'macrozheng/mall',
    'elunez/eladmin',
    'lenve/vhr',
    'pig-mesh/pig',
]
DOMESTIC_ENTERPRISE_REPO_HINTS = (
    'ruoyi',
    '若依',
    'jeecg',
    'jeecgboot',
    'mall',
    'eladmin',
    'vhr',
    'pig-mesh',
)
DOMESTIC_ENTERPRISE_EXCLUDED_HINTS = (
    'hutool',
    'sa-token',
)
H1_DISCOVERY_PAGES = 4
H1_DISCOVERY_PAGE_SIZE = 50
MAX_ENRICH_CANDIDATES = 24
GITHUB_SIGNAL_WEIGHT = 0.1
ROUTE_SIGNAL_WEIGHT = 0.9
DOMESTIC_ENTERPRISE_MODE = str(os.environ.get('TARGET_SCOUT_DOMESTIC_ENTERPRISE_MODE', '0')).lower() not in ('0', 'false', 'no')
EMAIL_RE = re.compile(r'[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}', re.IGNORECASE)
H1_URL_RE = re.compile(r'https?://hackerone\.com/[^\s)\]]+', re.IGNORECASE)
H1_HANDLE_RE = re.compile(r'https?://hackerone\.com/([A-Za-z0-9_.-]+)', re.IGNORECASE)
GITHUB_REPO_RE = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')
TOKEN_SPLIT_RE = re.compile(r'[^a-z0-9]+')
LOW_AUDITABILITY_REPO_NAMES = {
    'security',
    'security-advisories',
    'advisories',
    'security-policy',
    'vulnerability-disclosure',
}
LOW_AUDITABILITY_TEXT_HINTS = (
    'advisories',
    'advisory',
    'bug bounty program',
    'classification matrix',
    'coordinated vulnerability disclosure',
    'maintenance and security',
    'policies and deliverables',
    'policy document',
    'security coordination',
    'security policy',
    'transparency report',
)
AUDITABLE_PRODUCT_HINTS = (
    'api',
    'app',
    'backend',
    'cms',
    'daemon',
    'dashboard',
    'framework',
    'gateway',
    'library',
    'platform',
    'proxy',
    'runtime',
    'sdk',
    'server',
    'service',
    'web',
)
TARGET_KIND_REPO_HINTS = (
    (
        'browser_surface',
        (
            'puppeteer/',
            'electron/',
            'tauri',
            'playwright',
            'brave-core',
            'brave-browser',
            'browser',
            'webview',
            'extension',
        ),
    ),
    (
        'native_app',
        (
            'flutter/',
            'android',
            'ios',
            'desktop',
            'client',
            'daemon',
            'getzola/zola',
            'hirosystems/stacks-subnets',
        ),
    ),
    (
        'gateway_proxy_protocol',
        (
            'kong/',
            'envoy',
            'apisix',
            'gateway',
            'proxy',
            'ingress',
        ),
    ),
    (
        'plugin_ecosystem',
        (
            'plugin',
            'plugins',
            'marketplace',
            'wordpress',
            'jenkins',
        ),
    ),
    (
        'library_sdk',
        (
            'filamentphp/filament',
            'langchain',
            'mruby/mruby',
            'shopify/ess',
            'smartcontractkit/staking-v0.1',
            'pytorch',
            'tensorflow',
            'dependabot',
            'hyperledger/fabric-protos-go',
            'sdk',
            'runtime',
            'library',
            'libraries',
        ),
    ),
    (
        'application_platform',
        (
            'discourse',
            'rocketchat',
            'mattermost',
            'gitlab',
            'grafana',
            'kibana',
            'harbor',
            'sentry',
            'immich',
            'matomo',
            'metabase',
            'budibase',
            'directus',
            'appwrite',
            'appsmith',
            'streamlit',
            'tooljet',
            'nextcloud',
            'supabase',
        ),
    ),
    (
        'web_platform',
        (
            'fastify/fastify',
            'rails/',
            'laravel/',
            'django/',
            'symfony/',
            'spring-framework',
            'spring-boot',
            'express',
            'fastapi',
            'next.js',
            'nuxt',
            'angular/',
            'react',
            'vue',
            'quarkus',
            'aspnetcore',
        ),
    ),
)
IOS_PLATFORM_HINTS = (
    '/ios',
    ' ios',
    'iphone',
    'ipad',
    'swiftui',
    'xcodeproj',
    'xcworkspace',
    'cocoapods',
    'testflight',
)
ANDROID_PLATFORM_HINTS = (
    '/android',
    ' android',
    'gradle',
    'adb',
    'androidmanifest',
    'play store',
)



def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()



def append_log(event: Dict[str, Any]) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with RUNS_JSONL.open('a', encoding='utf-8') as handle:
        handle.write(json.dumps(event, ensure_ascii=False) + '\n')
    LATEST_JSON.write_text(json.dumps(event, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')



def log_event(run_id: str, phase: str, **extra: Any) -> None:
    payload: Dict[str, Any] = {'ts': now_iso(), 'run_id': run_id, 'phase': phase}
    payload.update(extra)
    append_log(payload)



def proxyless_env() -> Optional[Dict[str, str]]:
    if not any(os.environ.get(key) for key in PROXY_ENV_KEYS):
        return None
    env = os.environ.copy()
    for key in PROXY_ENV_KEYS:
        env.pop(key, None)
    return env


def is_proxy_failure(message: str) -> bool:
    lowered = clean_str(message).lower()
    return any(token in lowered for token in PROXY_FAILURE_TOKENS)


def run(args: Sequence[str], *, timeout: Optional[int] = None) -> str:
    effective_timeout = bounded_timeout(timeout or SCOUT_CMD_TIMEOUT_SECONDS, 'command')
    cmd = list(args)
    clean_env = proxyless_env()
    attempted_proxyless = False
    while True:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=effective_timeout,
            env=clean_env if attempted_proxyless else None,
        )
        stdout = clean_str(completed.stdout)
        stderr = clean_str(completed.stderr)
        if completed.returncode == 0:
            return stdout
        combined = '\n'.join(part for part in (stdout, stderr) if part).strip()
        if not attempted_proxyless and clean_env is not None and is_proxy_failure(combined):
            attempted_proxyless = True
            continue
        raise RuntimeError(combined or f'command failed: {cmd!r}')



def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return default



def load_config() -> Dict[str, Any]:
    data = load_json(CONFIG, {})
    return data if isinstance(data, dict) else {}



def configured_timeout(config_key: str, env_name: str, default: int) -> int:
    value = os.getenv(env_name)
    if value in (None, ''):
        value = load_config().get(config_key)
    try:
        parsed = int(str(value).strip())
        if parsed > 0:
            return parsed
    except Exception:
        pass
    return default


SCOUT_CMD_TIMEOUT_SECONDS = configured_timeout('target_scout_cmd_timeout_seconds', 'TARGET_SCOUT_CMD_TIMEOUT_SECONDS', 45)
GITHUB_CMD_TIMEOUT_SECONDS = configured_timeout('target_scout_github_timeout_seconds', 'TARGET_SCOUT_GITHUB_TIMEOUT_SECONDS', 20)
HACKERONE_CMD_TIMEOUT_SECONDS = configured_timeout('target_scout_hackerone_timeout_seconds', 'TARGET_SCOUT_HACKERONE_TIMEOUT_SECONDS', 30)
GITHUB_DISCOVERY_SOFT_TARGET = configured_timeout('target_scout_github_discovery_soft_target', 'TARGET_SCOUT_GITHUB_DISCOVERY_SOFT_TARGET', 8)
GITHUB_DISCOVERY_PER_QUERY = configured_timeout('target_scout_github_per_query', 'TARGET_SCOUT_GITHUB_PER_QUERY', 24)
GITHUB_DISCOVERY_PAGE_LIMIT = configured_timeout('target_scout_github_page_limit', 'TARGET_SCOUT_GITHUB_PAGE_LIMIT', 3)
SCOUT_GLOBAL_TIMEOUT_SECONDS = configured_timeout('target_scout_global_timeout_seconds', 'TARGET_SCOUT_GLOBAL_TIMEOUT_SECONDS', 1200)
PROXY_ENV_KEYS = ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy')
PROXY_FAILURE_TOKENS = (
    'proxyconnect',
    'connect: connection refused',
    'dial tcp 127.0.0.1:8890',
)


class ScoutBudgetExceeded(RuntimeError):
    pass


SCOUT_DEADLINE_MONOTONIC = time.monotonic() + SCOUT_GLOBAL_TIMEOUT_SECONDS


def remaining_budget_seconds() -> float:
    return SCOUT_DEADLINE_MONOTONIC - time.monotonic()


def check_scout_budget(phase: str, *, min_seconds: float = 1.0) -> None:
    remaining = remaining_budget_seconds()
    if remaining <= min_seconds:
        raise ScoutBudgetExceeded(
            f'target scout global timeout after {SCOUT_GLOBAL_TIMEOUT_SECONDS}s during {phase}'
        )


def bounded_timeout(requested: Optional[int], phase: str) -> int:
    check_scout_budget(phase)
    budget = max(1, int(remaining_budget_seconds()))
    if requested is None or requested <= 0:
        requested = SCOUT_CMD_TIMEOUT_SECONDS
    return max(1, min(int(requested), budget))


def clean_str(value: Any) -> str:
    return str(value or '').strip()



def repo_identifier(value: Any) -> str:
    if isinstance(value, dict):
        for key in ('repo', 'full_name', 'fullName', 'repository'):
            text = clean_str(value.get(key)).lower()
            if text:
                return text
        return ''
    return clean_str(value).lower()


def normalize_repo_text(value: Any) -> str:
    text = repo_identifier(value).rstrip('/')
    if text.startswith('https://github.com/'):
        text = text.split('github.com/', 1)[1]
    text = text.rstrip(').,]')
    return text if GITHUB_REPO_RE.fullmatch(text) else ''


def parse_json_output(text: str) -> Any:
    return json.loads(text)



def cli_value(value: Any) -> str:
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)



def wrapper_call(binary: str, tool: str, *, timeout: Optional[int] = None, **kwargs: Any) -> Dict[str, Any]:
    cmd = [str(WORKSPACE / 'bin' / binary), 'call', tool]
    for key, value in kwargs.items():
        if value in (None, '', [], {}):
            continue
        cmd.append(f'{key}={cli_value(value)}')
    return parse_json_output(run(cmd, timeout=timeout))



@lru_cache(maxsize=512)
def github_repo_check(repo: str) -> Dict[str, Any]:
    check_scout_budget('github_repo_check')
    try:
        output = run(
            [str(WORKSPACE / 'bin' / 'github-mcp'), 'repo-check', repo],
            timeout=GITHUB_CMD_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        combined = clean_str(str(exc)).lower()
        if '404' in combined or 'not found' in combined:
            return {'ok': False, 'repo': repo.lower(), 'not_found': True}
        raise RuntimeError(f'github repo-check failed for {repo}: {exc}')
    combined = output.lower()
    if '404' in combined or 'not found' in combined:
        return {'ok': False, 'repo': repo.lower(), 'not_found': True}
    return parse_json_output(output)



def github_scout_search(query: str, per_page: int = 8, page: int = 1) -> Dict[str, Any]:
    check_scout_budget('github_scout_search')
    output = run(
        [
            str(WORKSPACE / 'bin' / 'github-mcp'),
            'scout-search',
            query,
            '--per-page',
            str(per_page),
            '--page',
            str(page),
        ],
        timeout=GITHUB_CMD_TIMEOUT_SECONDS,
    )
    return parse_json_output(output)



def hackerone_call(tool: str, *, timeout: Optional[int] = None, **kwargs: Any) -> Dict[str, Any]:
    return wrapper_call('hackerone-mcp', tool, timeout=timeout or HACKERONE_CMD_TIMEOUT_SECONDS, **kwargs)



def has_h1_credentials() -> bool:
    config = load_config()
    username = os.getenv('HACKERONE_API_USERNAME') or os.getenv('H1_API_USERNAME') or config.get('hackerone_api_username') or config.get('h1_api_username') or config.get('hackerone_api_identifier') or config.get('h1_api_identifier')
    token = os.getenv('HACKERONE_API_TOKEN') or os.getenv('H1_API_TOKEN') or config.get('hackerone_api_token') or config.get('h1_api_token') or config.get('hackerone_apikey') or config.get('h1_apikey')
    return bool(clean_str(username) and clean_str(token))



def parse_iso_datetime(value: Any) -> Optional[dt.datetime]:
    text = clean_str(value)
    if not text:
        return None
    try:
        return dt.datetime.fromisoformat(text.replace('Z', '+00:00'))
    except Exception:
        return None


def recent_run_exclusion_hours() -> int:
    return configured_timeout(
        'target_scout_recent_run_exclusion_hours',
        'TARGET_SCOUT_RECENT_RUN_EXCLUSION_HOURS',
        72,
    )


def load_recent_selected() -> Set[str]:
    data = load_json(STATE, {})
    out: Set[str] = set()
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=recent_run_exclusion_hours())
    for run_item in data.get('runs', []) or []:
        repo = clean_str(run_item.get('repo')).lower()
        stage = clean_str(run_item.get('stage')).upper()
        failed_stage = clean_str(run_item.get('failed_stage')).upper()
        last_error = clean_str(run_item.get('last_error')).lower()
        if stage == 'FAILED' and failed_stage == 'DEPLOY' and is_deploy_infrastructure_failure(last_error):
            continue
        if stage == 'FAILED' and failed_stage == 'SEND_MAIL' and is_send_mail_infrastructure_failure(last_error):
            continue
        stamp = parse_iso_datetime(run_item.get('updated_at')) or parse_iso_datetime(run_item.get('created_at'))
        if repo and stamp and stamp >= cutoff:
            out.add(repo)
    return out


def is_deploy_infrastructure_failure(message: str) -> bool:
    text = clean_str(message).lower()
    if not text:
        return False
    signals = (
        'invalid_api_key',
        'api_key_required',
        'insufficient_balance',
        'unexpected status 401 unauthorized',
        'unexpected status 403 forbidden',
        'stream disconnected before completion',
        'failed to connect to github.com',
        "couldn't connect to server",
        'error in the http2 framing layer',
        '命令超时',
        'git fetch --all --prune',
    )
    return any(signal in text for signal in signals)


def is_send_mail_infrastructure_failure(message: str) -> bool:
    text = clean_str(message).lower()
    if not text:
        return False
    signals = (
        'proton 登录态失效',
        'proton login',
        'browser_auth_expired',
        '登录态失效',
    )
    return any(signal in text for signal in signals)



def load_persistent_exclusions() -> Set[str]:
    data = load_json(EXCLUSIONS, {})
    out: Set[str] = set()
    if isinstance(data, dict):
        for value in data.values():
            if isinstance(value, list):
                for item in value:
                    repo = normalize_repo_text(item)
                    if repo:
                        out.add(repo)
        for key in ('repos', 'excluded_repos'):
            if isinstance(data.get(key), list):
                for item in data[key]:
                    repo = normalize_repo_text(item)
                    if repo:
                        out.add(repo)
    elif isinstance(data, list):
        for item in data:
            repo = normalize_repo_text(item)
            if repo:
                out.add(repo)
    out.update(load_memory_exclusions())
    configured = os.getenv('VULNPILOT_TARGET_REPO_EXCLUSIONS', '')
    out.update(normalize_repo_text(item) for item in configured.split(',') if normalize_repo_text(item))
    return out


def load_memory_exclusions() -> Set[str]:
    marker = '历史目标排除集需要长期记住：'
    repo_re = re.compile(r'^\s*-\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\s*$')
    try:
        lines = MEMORY_FILE.read_text(encoding='utf-8').splitlines()
    except Exception:
        return set()
    collecting = False
    out: Set[str] = set()
    for raw_line in lines:
        line = str(raw_line or '')
        if not collecting:
            if marker in line:
                collecting = True
            continue
        stripped = line.strip()
        if not stripped:
            continue
        if not line.startswith('  - '):
            break
        match = repo_re.match(line)
        if not match:
            continue
        repo = normalize_repo_text(match.group(1))
        if repo:
            out.add(repo)
    return out



@lru_cache(maxsize=2048)
def reports_contains(repo: str) -> bool:
    token = repo.lower()
    try:
        result = subprocess.run(['rg', '-n', '-m', '1', token, str(REPORTS)], capture_output=True, text=True)
        return result.returncode == 0
    except Exception:
        return False



def candidate_text(summary: Dict[str, Any]) -> str:
    parts: List[str] = []
    if isinstance(summary, dict):
        scalar_keys = (
            'repo',
            'full_name',
            'fullName',
            'repository',
            'name',
            'description',
            'homepage',
            'security_policy_url',
            'advisory_url',
        )
        list_keys = ('topics', 'reasons')
        for key in scalar_keys:
            value = clean_str(summary.get(key))
            if value:
                parts.append(value)
        for key in list_keys:
            for item in summary.get(key) or []:
                value = clean_str(item)
                if value:
                    parts.append(value)
        for release in summary.get('latest_releases') or []:
            if not isinstance(release, dict):
                continue
            for key in ('tag_name', 'name'):
                value = clean_str(release.get(key))
                if value:
                    parts.append(value)
    else:
        value = clean_str(summary)
        if value:
            parts.append(value)
    return '\n'.join(parts).lower()


def candidate_identity_tokens(summary: Dict[str, Any]) -> Set[str]:
    parts: List[str] = []
    if isinstance(summary, dict):
        for key in ('repo', 'full_name', 'fullName', 'repository', 'name'):
            value = clean_str(summary.get(key)).lower()
            if value:
                parts.append(value)
    else:
        value = clean_str(summary).lower()
        if value:
            parts.append(value)
    tokens: Set[str] = set()
    for item in parts:
        tokens.update(token for token in TOKEN_SPLIT_RE.split(item) if token)
    return tokens


def target_kind(summary: Dict[str, Any]) -> str:
    combined = candidate_text(summary)
    if 'puppeteer/' in combined or 'puppeteer' in combined:
        return 'browser_surface'
    if any(
        token in combined
        for token in (
            'jeecgboot/jeecgboot',
            'jeecgboot/jeecg-boot',
            'jeecg-boot',
            'jeecgboot',
            'jeecg',
            'ruoyi',
            'yudao',
            'eladmin',
            'macrozheng/mall',
            'pig-mesh',
            'low-code',
            'lowcode',
            '低代码',
            '后台管理系统',
            'enterprise platform',
            'admin platform',
        )
    ):
        return 'application_platform'
    for kind, hints in TARGET_KIND_REPO_HINTS:
        if any(hint in combined for hint in hints):
            return kind
    if any(
        token in combined
        for token in (
            '协作平台',
            'admin app',
            'headless cms',
            'developer platform',
            '控制台',
            '管理后台',
            '应用平台',
            'application platform',
            'web application',
            'saas',
        )
    ):
        return 'application_platform'
    if any(
        token in combined
        for token in (
            'sdk',
            'client library',
            'library',
            'toolkit',
            '模型框架',
            'inference runtime',
        )
    ):
        return 'library_sdk'
    if any(
        token in combined
        for token in (
            '框架',
            'web 平台',
            'web framework',
            'server-side app',
            'web app',
        )
    ):
        return 'web_platform'
    return 'web_platform'


def native_platform(summary: Dict[str, Any]) -> str:
    combined = candidate_text(summary)
    identity_tokens = candidate_identity_tokens(summary)
    if 'ios' in identity_tokens:
        return 'ios'
    if 'android' in identity_tokens:
        return 'android'
    if any(hint in combined for hint in IOS_PLATFORM_HINTS):
        return 'ios'
    if any(hint in combined for hint in ANDROID_PLATFORM_HINTS):
        return 'android'
    return ''


@lru_cache(maxsize=1)
def ios_environment_support() -> Dict[str, Any]:
    xcode_apps = sorted(path.name for path in Path('/Applications').glob('Xcode*.app'))
    if not xcode_apps:
        return {'ok': False, 'reason': 'missing /Applications/Xcode*.app'}
    completed = subprocess.run(
        ['xcrun', 'simctl', 'list', 'devices'],
        capture_output=True,
        text=True,
        timeout=bounded_timeout(10, 'ios_environment_support'),
    )
    if completed.returncode != 0:
        return {
            'ok': False,
            'reason': clean_str(completed.stderr or completed.stdout) or 'xcrun simctl unavailable',
        }
    return {'ok': True, 'reason': ''}


def environment_support(candidate: Dict[str, Any]) -> Dict[str, Any]:
    platform = native_platform(candidate)
    if platform == 'ios':
        support = ios_environment_support()
        if not support.get('ok'):
            return {
                'ok': False,
                'native_platform': platform,
                'reason': f"iOS toolchain unavailable on this host: {support.get('reason')}",
            }
    return {'ok': True, 'native_platform': platform, 'reason': ''}


def auditability_support(candidate: Dict[str, Any]) -> Dict[str, Any]:
    repo = clean_str(candidate.get('repo')).lower()
    repo_name = repo.rsplit('/', 1)[-1]
    description = clean_str(candidate.get('description')).lower()
    topics = {clean_str(item).lower() for item in candidate.get('topics') or [] if clean_str(item)}
    releases = candidate.get('latest_releases') or []
    stars = int(candidate.get('stars') or 0)
    file_count = candidate.get('file_count')

    if bool(candidate.get('archived')):
        return {
            'ok': False,
            'reason': 'archived repository is excluded from active target scouting',
        }

    product_hint_count = sum(1 for hint in AUDITABLE_PRODUCT_HINTS if hint in candidate_text(candidate))
    low_hint_count = sum(1 for hint in LOW_AUDITABILITY_TEXT_HINTS if hint in description)
    if topics & {'security', 'advisory', 'advisories', 'policy'}:
        low_hint_count += 1

    if repo_name in LOW_AUDITABILITY_REPO_NAMES and not releases and stars < 100:
        return {
            'ok': False,
            'reason': f'low-auditability policy/advisory repository: {repo_name}',
        }
    if low_hint_count >= 2 and product_hint_count <= 1 and not releases and stars < 500:
        return {
            'ok': False,
            'reason': 'low-auditability repository appears to contain disclosure policy/advisory material rather than product code',
        }
    if isinstance(file_count, int) and file_count < 20 and repo_name in LOW_AUDITABILITY_REPO_NAMES:
        return {'ok': False, 'reason': 'low-auditability repository has too few product files'}
    return {'ok': True, 'reason': ''}



def read_github_file(repo: str, path: str) -> str:
    check_scout_budget('read_github_file')
    owner, name = repo.split('/', 1)
    try:
        encoded = run(
            ['gh', 'api', f'repos/{owner}/{name}/contents/{path}', '--jq', '.content'],
            timeout=GITHUB_CMD_TIMEOUT_SECONDS,
        )
    except Exception:
        return ''
    if not encoded:
        return ''
    try:
        return base64.b64decode(encoded).decode('utf-8', errors='ignore')
    except Exception:
        return ''



def read_repo_readme(repo: str) -> str:
    check_scout_budget('read_repo_readme')
    owner, name = repo.split('/', 1)
    try:
        encoded = run(
            ['gh', 'api', f'repos/{owner}/{name}/readme', '--jq', '.content'],
            timeout=GITHUB_CMD_TIMEOUT_SECONDS,
        )
    except Exception:
        return ''
    if not encoded:
        return ''
    try:
        return base64.b64decode(encoded).decode('utf-8', errors='ignore')
    except Exception:
        return ''



def extract_h1_urls(texts: Iterable[str]) -> List[str]:
    urls: List[str] = []
    for text in texts:
        for match in H1_URL_RE.findall(clean_str(text)):
            value = match.rstrip(').,]>_`"\'')
            if value not in urls:
                urls.append(value)
    return urls


def extract_h1_handles(urls: Iterable[str]) -> List[str]:
    handles: List[str] = []
    for url in urls:
        match = H1_HANDLE_RE.search(clean_str(url))
        if not match:
            continue
        handle = clean_str(match.group(1)).strip().strip('/').lower()
        if handle and handle not in handles:
            handles.append(handle)
    return handles



def extract_emails(texts: Iterable[str]) -> List[str]:
    emails: List[str] = []
    for text in texts:
        for match in EMAIL_RE.findall(clean_str(text)):
            if match not in emails:
                emails.append(match)
    return emails



def official_bounty_signal(texts: Iterable[str]) -> bool:
    combined = '\n'.join(clean_str(text) for text in texts).lower()
    return any(token in combined for token in ['bug bounty', 'bounty', '漏洞奖励', '奖励计划', 'security reward'])



def official_zdi_signal(texts: Iterable[str]) -> bool:
    combined = '\n'.join(clean_str(text) for text in texts).lower()
    return 'zdi' in combined or 'zerodayinitiative' in combined or 'zero day initiative' in combined



def merge_candidate(store: Dict[str, Dict[str, Any]], repo_summary: Dict[str, Any], *, source: str, h1_handle: str = '') -> None:
    repo = clean_str(repo_summary.get('repo')).lower()
    if not repo or '/' not in repo:
        return
    candidate = store.setdefault(repo, dict(repo_summary))
    candidate['repo'] = repo
    candidate['target_kind'] = target_kind(candidate)
    candidate.setdefault('discovery_sources', [])
    if source not in candidate['discovery_sources']:
        candidate['discovery_sources'].append(source)
    candidate.setdefault('h1_candidate_handles', [])
    if h1_handle and h1_handle not in candidate['h1_candidate_handles']:
        candidate['h1_candidate_handles'].append(h1_handle)



def discover_from_github(run_id: str, excluded: Set[str]) -> Dict[str, Dict[str, Any]]:
    store: Dict[str, Dict[str, Any]] = {}
    if DOMESTIC_ENTERPRISE_MODE:
        for repo in DOMESTIC_ENTERPRISE_TARGET_SEEDS:
            repo_key = clean_str(repo).lower()
            if not repo_key or repo_key in excluded or reports_contains(repo_key):
                continue
            try:
                repo_summary = github_repo_check(repo_key)
            except Exception as exc:
                log_event(run_id, 'domestic_seed_repo_check_error', repo=repo_key, error=str(exc))
                continue
            if repo_summary.get('not_found'):
                log_event(run_id, 'domestic_seed_not_found', repo=repo_key)
                continue
            merge_candidate(store, repo_summary, source='domestic_enterprise_seed')
            log_event(run_id, 'domestic_seed_added', repo=repo_key)
    for query in GITHUB_SEARCH_QUERIES:
        for page in range(1, GITHUB_DISCOVERY_PAGE_LIMIT + 1):
            log_event(run_id, 'github_query_start', query=query, page=page)
            try:
                results = github_scout_search(
                    query,
                    per_page=GITHUB_DISCOVERY_PER_QUERY,
                    page=page,
                ).get('results', [])
                log_event(
                    run_id,
                    'github_query_ok',
                    query=query,
                    page=page,
                    result_count=len(results),
                    per_page=GITHUB_DISCOVERY_PER_QUERY,
                )
            except Exception as exc:
                log_event(run_id, 'github_query_error', query=query, page=page, error=str(exc))
                break
            for item in results:
                repo = clean_str(item.get('repo')).lower()
                if not repo or repo in excluded or reports_contains(repo):
                    continue
                merge_candidate(store, item, source='github_search')
            if len(store) >= GITHUB_DISCOVERY_SOFT_TARGET:
                log_event(
                    run_id,
                    'github_query_short_circuit',
                    query=query,
                    page=page,
                    candidate_count=len(store),
                    soft_target=GITHUB_DISCOVERY_SOFT_TARGET,
                )
                return store
            if len(results) < GITHUB_DISCOVERY_PER_QUERY:
                log_event(
                    run_id,
                    'github_query_exhausted',
                    query=query,
                    page=page,
                    result_count=len(results),
                )
                break
    return store



def _extract_h1_repo_hints(program_item: Dict[str, Any], scope_summary: Optional[Dict[str, Any]] = None) -> List[str]:
    hints = list(program_item.get('policy_github_repos') or [])
    if scope_summary:
        hints.extend((scope_summary.get('summary') or {}).get('github_repo_hints') or [])
    unique: List[str] = []
    for hint in hints:
        value = normalize_repo_text(hint)
        if value and value not in unique:
            unique.append(value)
    return unique



def discover_from_hackerone(run_id: str, excluded: Set[str]) -> Dict[str, Dict[str, Any]]:
    store: Dict[str, Dict[str, Any]] = {}
    if DOMESTIC_ENTERPRISE_MODE:
        log_event(run_id, 'hackerone_skipped', reason='domestic_enterprise_mode')
        return store
    if not has_h1_credentials():
        log_event(run_id, 'hackerone_skipped', reason='missing_credentials')
        return store
    for page in range(1, H1_DISCOVERY_PAGES + 1):
        log_event(run_id, 'hackerone_programs_page_start', page=page)
        try:
            program_items = hackerone_call('programs.list', page=page, pageSize=H1_DISCOVERY_PAGE_SIZE).get('items', [])
            log_event(run_id, 'hackerone_programs_page', page=page, count=len(program_items))
        except Exception as exc:
            log_event(run_id, 'hackerone_programs_page_error', page=page, error=str(exc))
            continue
        fallback_budget = 10
        for program_item in program_items:
            handle = clean_str(program_item.get('handle')).lower()
            if not handle:
                continue
            scope_summary = None
            repo_hints = _extract_h1_repo_hints(program_item)
            if not repo_hints and fallback_budget > 0 and (program_item.get('offers_bounties') or program_item.get('open_scope')):
                try:
                    log_event(run_id, 'hackerone_scope_summary_start', handle=handle, page=page, fallback_budget=fallback_budget)
                    scope_summary = hackerone_call('scopes.summary', handle=handle)
                    repo_hints = _extract_h1_repo_hints(program_item, scope_summary)
                    fallback_budget -= 1
                    log_event(run_id, 'hackerone_scope_summary_ok', handle=handle, page=page, repo_hint_count=len(repo_hints), fallback_budget=fallback_budget)
                except Exception as exc:
                    log_event(run_id, 'hackerone_scope_summary_error', handle=handle, error=str(exc))
            for repo in repo_hints:
                if repo in excluded or reports_contains(repo):
                    continue
                try:
                    repo_summary = github_repo_check(repo)
                except Exception as exc:
                    log_event(run_id, 'h1_repo_check_error', repo=repo, handle=handle, error=str(exc))
                    continue
                if repo_summary.get('not_found'):
                    continue
                merge_candidate(store, repo_summary, source='hackerone_program', h1_handle=handle)
    return store



def collect_repo_evidence(repo_summary: Dict[str, Any]) -> Dict[str, Any]:
    repo = clean_str(repo_summary.get('repo')).lower()
    security_policy = read_github_file(repo, '.github/SECURITY.md') or read_github_file(repo, 'SECURITY.md')
    readme = read_repo_readme(repo)
    texts = [security_policy, readme]
    return {
        'security_policy': security_policy,
        'readme': readme,
        'official_h1_urls': extract_h1_urls(texts),
        'official_emails': extract_emails(texts),
        'official_bounty_signal': official_bounty_signal(texts),
        'official_zdi_signal': official_zdi_signal(texts),
    }



def classify_submission_route(candidate: Dict[str, Any], evidence: Dict[str, Any], h1_resolution: Dict[str, Any], h1_target: Dict[str, Any]) -> Dict[str, Any]:
    official_h1_urls = evidence.get('official_h1_urls') or []
    official_h1_handles = extract_h1_handles(official_h1_urls)
    official_emails = evidence.get('official_emails') or []
    official_bounty = bool(evidence.get('official_bounty_signal'))
    official_zdi = bool(evidence.get('official_zdi_signal'))
    h1_program_summary = (h1_target.get('program_summary') or {}) if h1_target.get('ok') else {}
    h1_confirmed = bool(h1_program_summary.get('ok'))
    h1_match = h1_resolution.get('match') or {}
    h1_handle = clean_str(h1_program_summary.get('handle') or h1_match.get('handle') or h1_target.get('handle'))
    h1_confidence = float(h1_match.get('confidence') or 0.0)
    h1_score = float(h1_target.get('score') or 0.0) if h1_target.get('ok') else 0.0
    h1_handle_matches_official_url = bool(h1_handle and h1_handle in official_h1_handles)
    h1_handle_mismatch_official_url = bool(official_h1_handles and h1_handle and not h1_handle_matches_official_url)
    official_route_confirmed = bool(official_bounty or h1_handle_matches_official_url)

    route_evidence: List[str] = []
    route_notes: List[str] = []
    if official_h1_urls:
        route_evidence.append(f"官方文档出现 HackerOne 链接：{', '.join(official_h1_urls[:3])}")
    if h1_confirmed:
        route_evidence.append(
            'HackerOne API 高置信匹配：'
            f"handle={h1_handle or 'unknown'}, eligible_scopes={h1_program_summary.get('eligible_scope_count')}, "
            f"public_hacktivity={h1_program_summary.get('hacktivity_count')}, critical={h1_program_summary.get('critical_public_count')}, high={h1_program_summary.get('high_public_count')}"
        )
    elif h1_resolution.get('ok'):
        route_notes.append(f"HackerOne 已发现候选 program，但当前匹配置信度仅 {h1_confidence:.2f}")
    if h1_handle_mismatch_official_url:
        route_notes.append(
            "官方文档中的 HackerOne handle 与 API 命中 handle 不一致，按保守规则降级。"
            f" official={','.join(official_h1_handles[:3])} api={h1_handle}"
        )
    if official_bounty and not h1_confirmed:
        route_evidence.append('官方文本明确出现 bounty / 奖励计划信号')
    if official_zdi:
        route_evidence.append('官方文本出现 ZDI / Zero Day Initiative 信号')
    if official_emails:
        route_evidence.append(f"官方文档出现安全联系邮箱：{', '.join(official_emails[:3])}")

    if h1_confirmed and official_route_confirmed and not h1_handle_mismatch_official_url:
        priority_tier = 'official_hackerone_or_bounty'
        submission_preference = 'hackerone'
        bounty_preference_level = 'high'
        route_strength = min(100.0, max(80.0, 60.0 + h1_score * 0.4))
        rationale = 'GitHub 官方文档与 HackerOne API program 证据能够相互印证，且 program scope/hacktivity 信号完整。'
    elif h1_confirmed:
        priority_tier = 'advisory_or_email'
        submission_preference = 'email' if official_emails else 'other_manual'
        bounty_preference_level = 'low'
        route_strength = min(60.0, max(45.0, 25.0 + h1_score * 0.15))
        rationale = 'HackerOne API 能找到候选 program，但官方资料没有把它高置信确认为当前 repo 的正式主提交路径，不能升级为第一优先。'
        route_notes.append('发现了 HackerOne program 候选，但缺少官方文档 / 官方 bounty 互证，按保守规则降级。')
    elif official_bounty:
        priority_tier = 'official_hackerone_or_bounty'
        submission_preference = 'other_manual'
        bounty_preference_level = 'medium'
        route_strength = 75.0
        rationale = '官方文档明确给出了奖励/赏金信号，但当前未拿到足够高置信的 HackerOne API program 绑定。'
    elif official_zdi:
        priority_tier = 'strong_zdi_precedent'
        submission_preference = 'zdi'
        bounty_preference_level = 'medium'
        route_strength = 60.0
        rationale = '当前可核验的强信号来自 ZDI 路线，而不是官方 HackerOne program。'
    else:
        priority_tier = 'advisory_or_email'
        submission_preference = 'email' if official_emails else 'other_manual'
        bounty_preference_level = 'low'
        route_strength = 40.0 if (official_emails or candidate.get('security_policy_url')) else 20.0
        rationale = '未高置信确认官方 HackerOne / bounty / ZDI 路线，只能保守降级到 Advisory/邮箱/人工私报。'
        if not official_emails and not official_h1_urls:
            route_notes.append('官方资料没有给出可直接确认的赏金入口')

    return {
        'priority_tier': priority_tier,
        'submission_preference': submission_preference,
        'submission_preference_rationale': rationale,
        'bounty_preference_level': bounty_preference_level,
        'route_signal_score': round(route_strength, 2),
        'route_evidence': route_evidence,
        'route_notes': route_notes,
        'h1_confirmed': h1_confirmed,
        'h1_resolution': h1_resolution,
        'h1_target': h1_target,
        'h1_program_summary': h1_program_summary,
    }



def assess_candidate(candidate: Dict[str, Any], run_id: str) -> Dict[str, Any]:
    repo = clean_str(candidate.get('repo')).lower()
    evidence = collect_repo_evidence(candidate)
    official_urls = list(evidence.get('official_h1_urls') or [])
    h1_resolution: Dict[str, Any] = {'ok': False}
    h1_target: Dict[str, Any] = {'ok': False}
    if has_h1_credentials():
        try:
            h1_resolution = hackerone_call(
                'programs.resolve_from_repo',
                repo=repo,
                officialUrls=official_urls,
                securityPolicyUrl=candidate.get('security_policy_url', ''),
                candidateHandles=candidate.get('h1_candidate_handles', []),
            )
            match = h1_resolution.get('match') or {}
            handle = clean_str(match.get('handle')).lower()
            if handle:
                h1_target = hackerone_call('programs.score_for_targeting', handle=handle)
        except Exception as exc:
            log_event(run_id, 'candidate_h1_enrich_error', repo=repo, error=str(exc))
    route = classify_submission_route(candidate, evidence, h1_resolution, h1_target)
    github_signal_score = min(float(candidate.get('score') or 0.0) * 10.0, 100.0)
    selection_score = round(
        github_signal_score * GITHUB_SIGNAL_WEIGHT + float(route['route_signal_score']) * ROUTE_SIGNAL_WEIGHT,
        2,
    )
    assessed = dict(candidate)
    assessed.update({
        'github_signal_score': round(github_signal_score, 2),
        'selection_score': selection_score,
        'repo_evidence': evidence,
        **route,
    })
    return assessed



def select_assessment_candidates(ranked_seed: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if DOMESTIC_ENTERPRISE_MODE:
        domestic = [
            item for item in ranked_seed
            if item.get('target_kind') != 'library_sdk'
            and not any(hint in candidate_text(item) for hint in DOMESTIC_ENTERPRISE_EXCLUDED_HINTS)
            and (
                'domestic_enterprise_seed' in (item.get('discovery_sources') or [])
                or any(hint in candidate_text(item) for hint in DOMESTIC_ENTERPRISE_REPO_HINTS)
            )
        ]
        if domestic:
            return domestic[:MAX_ENRICH_CANDIDATES]
    h1_discovered: List[Dict[str, Any]] = []
    others: List[Dict[str, Any]] = []
    for candidate in ranked_seed:
        sources = candidate.get('discovery_sources') or []
        if 'hackerone_program' in sources:
            h1_discovered.append(candidate)
        else:
            others.append(candidate)
    if not h1_discovered:
        return list(ranked_seed[:MAX_ENRICH_CANDIDATES])
    remaining = max(0, MAX_ENRICH_CANDIDATES - len(h1_discovered))
    return h1_discovered + others[:remaining]



def rank_candidates(candidates: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    def domestic_priority(item: Dict[str, Any]) -> int:
        text = candidate_text(item)
        if item.get('target_kind') == 'library_sdk':
            return 0
        if any(hint in text for hint in DOMESTIC_ENTERPRISE_EXCLUDED_HINTS):
            return 0
        sources = item.get('discovery_sources') or []
        if 'domestic_enterprise_seed' in sources:
            return 2
        if any(hint in text for hint in DOMESTIC_ENTERPRISE_REPO_HINTS):
            return 1
        return 0

    return sorted(
        candidates,
        key=lambda item: (
            -domestic_priority(item),
            -(item.get('selection_score') or 0.0),
            -(item.get('route_signal_score') or 0.0),
            -(item.get('github_signal_score') or 0.0),
            -(item.get('stars') or 0),
            clean_str(item.get('repo')),
        ),
    )



def select_best_candidate(ranked: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    if not ranked:
        raise ValueError('ranked candidates cannot be empty')
    domestic = [
        item for item in ranked
        if item.get('target_kind') != 'library_sdk'
        and not any(hint in candidate_text(item) for hint in DOMESTIC_ENTERPRISE_EXCLUDED_HINTS)
        and (
            'domestic_enterprise_seed' in (item.get('discovery_sources') or [])
            or any(hint in candidate_text(item) for hint in DOMESTIC_ENTERPRISE_REPO_HINTS)
        )
    ]
    if domestic:
        return domestic[0]
    preferred_h1 = [
        item for item in ranked
        if item.get('priority_tier') == 'official_hackerone_or_bounty'
        and item.get('submission_preference') == 'hackerone'
    ]
    if preferred_h1:
        return preferred_h1[0]
    return ranked[0]



def build_summary(best: Dict[str, Any], why_no_first: str) -> str:
    releases = best.get('latest_releases') or []
    release_text = ' / '.join(filter(None, [item.get('tag_name') for item in releases[:3]])) or '未获取到近期 release'
    official_urls = best.get('repo_evidence', {}).get('official_h1_urls') or []
    official_emails = best.get('repo_evidence', {}).get('official_emails') or []
    contributors = best.get('contributors_estimate')
    contributors_text = contributors if contributors not in (None, '') else '未获取'
    lines = [
        f"- 今日目标：{best['repo']}",
        f"- target_kind：{best.get('target_kind', 'web_platform')}",
        f"- priority_tier：{best.get('priority_tier')}",
        f"- submission_preference：{best.get('submission_preference')}",
        f"- submission_preference_rationale：{best.get('submission_preference_rationale')}",
        f"- bounty_preference_level：{best.get('bounty_preference_level')}",
        f"- selection_score：{best.get('selection_score')}",
        f"- GitHub / HackerOne 加权信号（GitHub 10% / Route 90%）：GitHub={best.get('github_signal_score')}，Route={best.get('route_signal_score')}",
        f"- 发现来源：{', '.join(best.get('discovery_sources', []))}",
        '- 护网策略命中：国内政企常见开源框架 / 后台 / 低代码 / OA / 权限体系优先；后续审计只保留 RCE、任意账户接管、SQL 注入或同级复合链高影响漏洞。',
        '- 为什么选它（3-5条）',
        '  1. 它符合护网准备阶段的国内政企常见开源技术栈优先策略，适合围绕后台、权限、文件/模板/任务/数据源和接口暴露做 RCE、任意账户接管、SQL 注入级高影响深挖。',
        f"  2. GitHub 侧具备明确的规模和活跃度：stars={best.get('stars')}，forks={best.get('forks')}，contributors≈{contributors_text}，recent_push={best.get('pushed_at')}。",
        f"  3. 披露路由已判定为 {best.get('priority_tier')} / {best.get('submission_preference')}，后续漏洞闭环具备现实执行路径。",
        f"  4. 在当前候选池里，它的综合加权得分 {best.get('selection_score')} 最高。",
        '- 规模与活跃度证据',
        f"  - Stars：{best.get('stars')}",
        f"  - Forks：{best.get('forks')}",
        f"  - Watchers/Subscribers：{best.get('watchers')}",
        f"  - Contributors：约 {contributors_text}",
        f"  - 最近推送：{best.get('pushed_at')}",
        f"  - 最近版本：{release_text}",
        '- GitHub 证据',
        f"  - Security Policy：{best.get('security_policy_url')}",
        f"  - 官方主页：{best.get('homepage') or '未显式配置'}",
        '- HackerOne / bounty / ZDI / Advisory / 邮箱证据',
    ]
    if official_urls:
        lines.append(f"  - 官方来源中的 HackerOne 链接：{', '.join(official_urls[:3])}")
    if official_emails:
        lines.append(f"  - 官方来源中的安全邮箱：{', '.join(official_emails[:3])}")
    for item in best.get('route_evidence', []):
        lines.append(f'  - {item}')
    for item in best.get('route_notes', []):
        lines.append(f'  - {item}')
    lines.extend([
        '- 若不是第一优先，必须解释为什么没有选到第一优先目标',
        f'  - {why_no_first}',
        '- 预期高影响挖掘方向（3条）',
        '  1. 认证绕过、默认后台入口、权限/菜单/角色缺陷组合到管理员或任意账户接管。',
        '  2. 上传导入、模板渲染、表达式/脚本执行、定时任务、代码生成、数据源配置等 RCE/任意文件写入到执行链。',
        '  3. Mapper/动态 SQL/报表/搜索/导入导出等 SQL 注入，或敏感凭证泄露后继续组合到账户接管/RCE 的复合链。',
        f"- 给我的确认指令：请回复“同意部署 {best['repo']}”",
    ])
    return '\n'.join(lines) + '\n'


def build_no_candidate_summary(*, reason: str, run_id: str, exclusion_count: int) -> str:
    return (
        "- 本轮 target scout 未选出可推进目标\n"
        f"- reason：{reason}\n"
        f"- run_id：{run_id}\n"
        f"- exclusion_count：{exclusion_count}\n"
        "- action：保持主漏洞披露流水线 idle，继续下一轮自动筛选；不要沿用旧目标摘要。\n"
    )



def main() -> None:
    parser = argparse.ArgumentParser(description='Deterministic GitHub + HackerOne target scout runner.')
    parser.add_argument('--out', default=str(OUT))
    args = parser.parse_args()

    run_id = f"target-scout:{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}:{os.getpid()}"
    log_event(run_id, 'start', out=args.out, github_queries=GITHUB_SEARCH_QUERIES, h1_enabled=has_h1_credentials())

    excluded = load_persistent_exclusions() | load_recent_selected()
    log_event(run_id, 'exclusions_loaded', exclusion_count=len(excluded), exclusions_sample=sorted(list(excluded))[:20])

    github_candidates = discover_from_github(run_id, excluded)
    h1_candidates = discover_from_hackerone(run_id, excluded)

    merged: Dict[str, Dict[str, Any]] = {}
    for source_map in (github_candidates, h1_candidates):
        for repo, candidate in source_map.items():
            existing = merged.setdefault(repo, dict(candidate))
            existing.setdefault('repo', repo)
            existing.setdefault('discovery_sources', [])
            existing.setdefault('h1_candidate_handles', [])
            for source in candidate.get('discovery_sources', []):
                if source and source not in existing['discovery_sources']:
                    existing['discovery_sources'].append(source)
            for handle in candidate.get('h1_candidate_handles', []):
                if handle and handle not in existing['h1_candidate_handles']:
                    existing['h1_candidate_handles'].append(handle)
            if candidate.get('stars') and not existing.get('stars'):
                existing.update(candidate)
            else:
                for key in ('homepage', 'security_policy_url', 'advisory_url', 'latest_releases', 'score', 'reasons', 'stars', 'forks', 'watchers', 'contributors_estimate', 'pushed_at'):
                    if existing.get(key) in (None, '', [], {}) and candidate.get(key) not in (None, '', [], {}):
                        existing[key] = candidate.get(key)

    environment_eligible: List[Dict[str, Any]] = []
    pruned_count = 0
    for candidate in merged.values():
        candidate['target_kind'] = target_kind(candidate)
        support = environment_support(candidate)
        if not support.get('ok'):
            pruned_count += 1
            log_event(
                run_id,
                'candidate_excluded_environment',
                repo=candidate.get('repo'),
                target_kind=candidate.get('target_kind'),
                native_platform=support.get('native_platform'),
                reason=support.get('reason'),
            )
            continue
        auditability = auditability_support(candidate)
        if not auditability.get('ok'):
            pruned_count += 1
            log_event(
                run_id,
                'candidate_excluded_auditability',
                repo=candidate.get('repo'),
                target_kind=candidate.get('target_kind'),
                reason=auditability.get('reason'),
            )
            continue
        environment_eligible.append(candidate)

    log_event(
        run_id,
        'environment_filter',
        input_count=len(merged),
        eligible_count=len(environment_eligible),
        pruned_count=pruned_count,
    )

    ranked_seed = sorted(
        environment_eligible,
        key=lambda item: (-(item.get('score') or 0), -(item.get('stars') or 0), clean_str(item.get('repo'))),
    )
    if not ranked_seed:
        log_event(run_id, 'no_candidates')
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(
            build_no_candidate_summary(reason='no_candidates', run_id=run_id, exclusion_count=len(excluded)),
            encoding='utf-8',
        )
        raise SystemExit('no eligible target candidate found')

    log_event(
        run_id,
        'discovered',
        github_candidate_count=len(github_candidates),
        hackerone_candidate_count=len(h1_candidates),
        unique_count=len(ranked_seed),
        top_seed_repos=[item.get('repo') for item in ranked_seed[:12]],
    )

    assessed: List[Dict[str, Any]] = []
    for candidate in select_assessment_candidates(ranked_seed):
        repo = clean_str(candidate.get('repo')).lower()
        log_event(run_id, 'candidate_assess_start', repo=repo)
        try:
            assessed_candidate = assess_candidate(candidate, run_id)
        except Exception as exc:
            log_event(run_id, 'candidate_assess_error', repo=repo, error=str(exc))
            continue
        assessed.append(assessed_candidate)
        log_event(
            run_id,
            'candidate_assess_ok',
            repo=repo,
            selection_score=assessed_candidate.get('selection_score'),
            priority_tier=assessed_candidate.get('priority_tier'),
            submission_preference=assessed_candidate.get('submission_preference'),
        )

    if not assessed:
        log_event(run_id, 'no_assessed_candidates', attempted_count=len(select_assessment_candidates(ranked_seed)))
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(
            build_no_candidate_summary(reason='no_assessed_candidates', run_id=run_id, exclusion_count=len(excluded)),
            encoding='utf-8',
        )
        raise SystemExit('no assessable target candidate found')

    ranked = rank_candidates(assessed)
    best = select_best_candidate(ranked)

    if DOMESTIC_ENTERPRISE_MODE:
        why_no_first = '本轮已切换为护网准备策略，国内政企常见开源框架与高危可挖性优先于 HackerOne/赏金路线。'
    else:
        why_no_first = (
            '本轮已出现可确认的官方 HackerOne / 官方 bounty 候选，且它在 GitHub 10% + 披露路由 90% 的加权评分后仍是最优。'
            if best.get('priority_tier') == 'official_hackerone_or_bounty'
            else '本轮没有任何候选在“官方 HackerOne / 官方 bounty 路由强度为主、GitHub 仓库价值为辅”的加权规则下达到更高综合分，因此保守落到次优披露路线。'
        )
    summary = build_summary(best, why_no_first)
    output_path = Path(args.out)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(summary, encoding='utf-8')
    log_event(
        run_id,
        'selected',
        repo=best.get('repo'),
        priority_tier=best.get('priority_tier'),
        submission_preference=best.get('submission_preference'),
        selection_score=best.get('selection_score'),
        github_signal_score=best.get('github_signal_score'),
        route_signal_score=best.get('route_signal_score'),
        out=str(output_path),
    )
    print(summary)


if __name__ == '__main__':
    main()
