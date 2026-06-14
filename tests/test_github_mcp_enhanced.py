from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MCP_DIR = ROOT / 'tools' / 'mcp'
sys.path.insert(0, str(MCP_DIR))

import github_mcp_enhanced as ghmcp  # noqa: E402


class GitHubMcpEnhancedTests(unittest.TestCase):
    def test_repo_summary_tolerates_release_fetch_failure(self) -> None:
        repo_payload = {
            'name': 'repo',
            'full_name': 'owner/repo',
            'description': 'desc',
            'language': 'Python',
            'topics': ['web'],
            'homepage': 'https://example.com',
            'html_url': 'https://github.com/owner/repo',
            'license': {'spdx_id': 'MIT'},
            'stargazers_count': 123,
            'forks_count': 45,
            'subscribers_count': 6,
            'open_issues_count': 7,
            'default_branch': 'main',
            'pushed_at': '2026-04-18T00:00:00Z',
            'updated_at': '2026-04-18T00:00:00Z',
            'archived': False,
            'disabled': False,
            'private': False,
        }
        with mock.patch.object(ghmcp, 'gh_json', side_effect=[repo_payload, RuntimeError('EOF')]):
            with mock.patch.object(ghmcp, 'gh_text', side_effect=RuntimeError('skip contributors')):
                summary = ghmcp.repo_summary('owner/repo')
        self.assertEqual(summary['repo'], 'owner/repo')
        self.assertEqual(summary['latest_releases'], [])

    def test_scout_search_scores_repository_search_items(self) -> None:
        with mock.patch.object(
            ghmcp,
            'mcporter_call',
            return_value={
                'items': [
                    {'full_name': 'owner/low', 'stargazers_count': 10},
                    {'full_name': 'owner/pass', 'stargazers_count': 12000, 'subscribers_count': 250},
                ]
            },
        ):
            result = ghmcp.scout_search('topic:web', 2)
        self.assertEqual(result['count'], 2)
        self.assertEqual(result['results'][0]['repo'], 'owner/pass')
        self.assertEqual(result['errors'], [])


if __name__ == '__main__':
    unittest.main()
