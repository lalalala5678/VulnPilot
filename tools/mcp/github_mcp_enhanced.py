#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode


RETRYABLE_ERROR_TOKENS = (
    'eof',
    'timeout',
    'timed out',
    'connection reset',
    'connection refused',
    'temporary failure',
    '502',
    '503',
    '504',
)

SCOUT_SEARCH_MCP_TIMEOUT_SECONDS = 10
SCOUT_SEARCH_GH_TIMEOUT_SECONDS = 20
PROXY_ENV_KEYS = ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy')
PROXY_FAILURE_TOKENS = (
    'proxyconnect',
    'connect: connection refused',
    'dial tcp 127.0.0.1:8890',
)


def proxyless_env() -> Optional[Dict[str, str]]:
    if not any(os.environ.get(key) for key in PROXY_ENV_KEYS):
        return None
    env = os.environ.copy()
    for key in PROXY_ENV_KEYS:
        env.pop(key, None)
    return env


def is_proxy_failure(message: str) -> bool:
    lowered = message.lower()
    return any(token in lowered for token in PROXY_FAILURE_TOKENS)


def run_cmd(
    args: List[str],
    *,
    retries: int = 2,
    retry_delay: float = 1.0,
    timeout: Optional[float] = None,
) -> str:
    last_error = ''
    clean_env = proxyless_env()
    use_proxyless = False
    attempt = 0
    while attempt <= retries:
        try:
            completed = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=clean_env if use_proxyless else None,
            )
        except subprocess.TimeoutExpired:
            last_error = f"Command {args!r} timed out after {timeout} seconds."
            if attempt < retries:
                time.sleep(retry_delay * (attempt + 1))
                attempt += 1
                continue
            raise RuntimeError(last_error)
        if completed.returncode == 0:
            return completed.stdout
        combined = '\n'.join(part for part in (completed.stdout, completed.stderr) if part).strip()
        last_error = combined or f"Command {args!r} returned non-zero exit status {completed.returncode}."
        if not use_proxyless and clean_env is not None and is_proxy_failure(last_error):
            use_proxyless = True
            attempt = 0
            continue
        if attempt < retries and any(token in last_error.lower() for token in RETRYABLE_ERROR_TOKENS):
            time.sleep(retry_delay * (attempt + 1))
            attempt += 1
            continue
        raise RuntimeError(last_error)
    raise RuntimeError(last_error or f'Command failed: {args!r}')



def mcporter_call(tool: str, *, timeout: Optional[float] = None, **kwargs: Any) -> Any:
    cmd = ['mcporter', 'call', f'github.{tool}']
    for key, value in kwargs.items():
        if value is None:
            continue
        if isinstance(value, bool):
            cmd.append(f'{key}={str(value).lower()}')
        else:
            cmd.append(f'{key}={value}')
    return json.loads(run_cmd(cmd, timeout=timeout))



def gh_text(path: str, *, timeout: Optional[float] = None, include_headers: bool = False) -> str:
    cmd = ['gh', 'api']
    if include_headers:
        cmd.append('-i')
    cmd.append(path)
    return run_cmd(cmd, timeout=timeout)


def gh_json(path: str, *, timeout: Optional[float] = None) -> Any:
    return json.loads(gh_text(path, timeout=timeout))


def contributors_estimate(owner: str, repo: str) -> Optional[int]:
    try:
        raw = gh_text(
            f'repos/{owner}/{repo}/contributors?per_page=1&anon=1',
            timeout=SCOUT_SEARCH_GH_TIMEOUT_SECONDS,
            include_headers=True,
        )
    except Exception:
        return None
    normalized = raw.replace('\r\n', '\n')
    header_text, _, body_text = normalized.partition('\n\n')
    link_match = re.search(r'(?im)^link:\s*(.+)$', header_text)
    if link_match:
        last_match = re.search(r'[?&]page=(\d+)>;\s*rel=\"last\"', link_match.group(1))
        if last_match:
            try:
                return int(last_match.group(1))
            except Exception:
                return None
    try:
        payload = json.loads(body_text.strip() or '[]')
    except Exception:
        return None
    if isinstance(payload, list):
        return 1 if payload else 0
    return None



def repo_summary(repo_full: str) -> Dict[str, Any]:
    owner, repo = repo_full.split('/', 1)
    repo_data = gh_json(f'repos/{owner}/{repo}')
    try:
        releases = gh_json(f'repos/{owner}/{repo}/releases?per_page=3')
    except Exception:
        releases = []
    contributors_count = contributors_estimate(owner, repo)
    return {
        'repo': repo_full,
        'owner': owner,
        'name': repo_data.get('name'),
        'full_name': repo_data.get('full_name'),
        'description': repo_data.get('description'),
        'language': repo_data.get('language'),
        'topics': repo_data.get('topics', []),
        'homepage': repo_data.get('homepage') or '',
        'html_url': repo_data.get('html_url') or f'https://github.com/{owner}/{repo}',
        'license': ((repo_data.get('license') or {}).get('spdx_id') or ''),
        'stars': repo_data.get('stargazers_count'),
        'forks': repo_data.get('forks_count'),
        'watchers': repo_data.get('subscribers_count'),
        'open_issues': repo_data.get('open_issues_count'),
        'default_branch': repo_data.get('default_branch'),
        'pushed_at': repo_data.get('pushed_at'),
        'updated_at': repo_data.get('updated_at'),
        'archived': repo_data.get('archived'),
        'disabled': repo_data.get('disabled'),
        'private': repo_data.get('private'),
        'security_policy_url': f'https://github.com/{owner}/{repo}/security/policy',
        'advisory_url': f'https://github.com/{owner}/{repo}/security/advisories/new',
        'latest_releases': [
            {
                'tag_name': item.get('tag_name'),
                'published_at': item.get('published_at'),
                'name': item.get('name'),
            }
            for item in releases[:3]
        ],
        'contributors_estimate': contributors_count,
    }



def score_repo(summary: Dict[str, Any]) -> Dict[str, Any]:
    score = 0
    reasons = []
    stars = int(summary.get('stars') or 0)
    if stars >= 30000:
        score += 3
        reasons.append('stars>=30000')
    elif stars >= 10000:
        score += 2
        reasons.append('stars>=10000')
    if summary.get('pushed_at'):
        score += 2
        reasons.append('has_recent_push_signal')
    if summary.get('watchers') and int(summary['watchers']) >= 200:
        score += 1
        reasons.append('watchers>=200')
    if summary.get('contributors_estimate') and int(summary['contributors_estimate']) >= 100:
        score += 2
        reasons.append('contributors>=100')
    if summary.get('archived'):
        score -= 5
        reasons.append('archived')
    topics = {str(item).lower() for item in summary.get('topics', [])}
    if topics & {'security', 'social-network', 'federation', 'web', 'server', 'framework'}:
        score += 1
        reasons.append('relevant_topics')
    if summary.get('homepage'):
        score += 1
        reasons.append('official_homepage')
    return {'score': score, 'reasons': reasons}


def summary_from_search_item(item: Dict[str, Any]) -> Dict[str, Any]:
    full_name = item.get('full_name') or item.get('repo')
    if not full_name:
        owner = (item.get('owner') or {}).get('login') or item.get('owner')
        name = item.get('name')
        if owner and name:
            full_name = f'{owner}/{name}'
    owner_login = (item.get('owner') or {}).get('login') or item.get('owner') or (full_name.split('/', 1)[0] if full_name and '/' in full_name else '')
    repo_name = item.get('name') or (full_name.split('/', 1)[1] if full_name and '/' in full_name else '')
    license_info = item.get('license') or {}
    return {
        'repo': full_name,
        'owner': owner_login,
        'name': repo_name,
        'full_name': full_name,
        'description': item.get('description'),
        'language': item.get('language'),
        'topics': item.get('topics', []) or [],
        'homepage': item.get('homepage') or '',
        'html_url': item.get('html_url') or (f'https://github.com/{full_name}' if full_name else ''),
        'license': license_info.get('spdx_id') or item.get('license') or '',
        'stars': item.get('stargazers_count') or item.get('stars'),
        'forks': item.get('forks_count') or item.get('forks'),
        'watchers': item.get('watchers_count') or item.get('watchers'),
        'open_issues': item.get('open_issues_count') or item.get('open_issues'),
        'default_branch': item.get('default_branch'),
        'pushed_at': item.get('pushed_at'),
        'updated_at': item.get('updated_at'),
        'archived': item.get('archived'),
        'disabled': item.get('disabled'),
        'private': item.get('private'),
        'security_policy_url': f'https://github.com/{full_name}/security/policy' if full_name else '',
        'advisory_url': f'https://github.com/{full_name}/security/advisories/new' if full_name else '',
        'latest_releases': item.get('latest_releases') or [],
        'contributors_estimate': item.get('contributors_estimate'),
    }


def gh_search_repositories(query: str, per_page: int, page: int = 1) -> Dict[str, Any]:
    params = urlencode(
        {
            'q': query,
            'per_page': per_page,
            'page': page,
            'sort': 'stars',
            'order': 'desc',
        }
    )
    return gh_json(f'search/repositories?{params}', timeout=SCOUT_SEARCH_GH_TIMEOUT_SECONDS)


def scout_search(query: str, per_page: int, page: int = 1) -> Dict[str, Any]:
    errors = []
    backend = 'mcporter'
    data: Dict[str, Any]
    if page == 1:
        try:
            data = mcporter_call(
                'search_repositories',
                query=query,
                perPage=per_page,
                minimal_output=False,
                timeout=SCOUT_SEARCH_MCP_TIMEOUT_SECONDS,
            )
        except Exception as exc:
            backend = 'gh_api'
            errors.append({'backend': 'mcporter', 'error': str(exc)})
            data = gh_search_repositories(query, per_page, page=page)
    else:
        backend = 'gh_api'
        data = gh_search_repositories(query, per_page, page=page)
    items = data.get('items') or data.get('repositories') or data.get('results') or []
    results = []
    for item in items[:per_page]:
        full_name = item.get('full_name') or f"{item.get('owner', {}).get('login')}/{item.get('name')}"
        if not full_name or '/' not in full_name:
            continue
        summary = summary_from_search_item(item)
        results.append({**summary, **score_repo(summary)})
    results.sort(key=lambda item: item.get('score', 0), reverse=True)
    return {'query': query, 'count': len(results), 'backend': backend, 'results': results, 'errors': errors}



def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='cmd', required=True)

    summary_parser = sub.add_parser('repo-summary')
    summary_parser.add_argument('repo')

    check_parser = sub.add_parser('repo-check')
    check_parser.add_argument('repo')

    search_parser = sub.add_parser('scout-search')
    search_parser.add_argument('query')
    search_parser.add_argument('--per-page', type=int, default=10)
    search_parser.add_argument('--page', type=int, default=1)

    args = parser.parse_args()
    if args.cmd == 'repo-summary':
        print(json.dumps(repo_summary(args.repo), ensure_ascii=False, indent=2))
    elif args.cmd == 'repo-check':
        summary = repo_summary(args.repo)
        print(json.dumps({**summary, **score_repo(summary)}, ensure_ascii=False, indent=2))
    elif args.cmd == 'scout-search':
        print(json.dumps(scout_search(args.query, args.per_page, page=args.page), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
