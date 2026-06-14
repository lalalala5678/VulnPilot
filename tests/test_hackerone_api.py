from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MCP_DIR = ROOT / 'tools' / 'mcp'
sys.path.insert(0, str(MCP_DIR))

import hackerone_api as h1api  # noqa: E402


TOP_LEVEL_PROGRAM = {
    'id': '21024',
    'type': 'program',
    'attributes': {
        'handle': 'bitwarden',
        'name': 'Bitwarden',
        'currency': 'usd',
        'policy': 'Source code is available at https://github.com/bitwarden/clients.',
        'submission_state': 'open',
        'state': 'public_mode',
        'offers_bounties': False,
        'open_scope': None,
    },
}


def make_program_resource(handle: str, name: str, policy: str = "") -> dict:
    resource = copy.deepcopy(TOP_LEVEL_PROGRAM)
    resource["attributes"]["handle"] = handle
    resource["attributes"]["name"] = name
    if policy:
        resource["attributes"]["policy"] = policy
    return resource


class HackerOneApiTests(unittest.TestCase):
    def test_program_get_accepts_top_level_program_resource(self) -> None:
        client = h1api.HackerOneApiClient()
        with mock.patch.object(client, 'program_get_raw', return_value=TOP_LEVEL_PROGRAM):
            result = client.program_get('bitwarden')
        self.assertTrue(result['ok'])
        self.assertEqual(result['program']['id'], '21024')
        self.assertEqual(result['program']['handle'], 'bitwarden')
        self.assertEqual(result['program']['name'], 'Bitwarden')
        self.assertEqual(result['program']['submission_state'], 'open')
        self.assertEqual(result['program']['state'], 'public_mode')
        self.assertEqual(result['program']['policy_github_repos'], ['bitwarden/clients'])

    def test_summarize_program_bundle_accepts_top_level_program_resource(self) -> None:
        summary = h1api.summarize_program_bundle(
            {
                'ok': True,
                'program': TOP_LEVEL_PROGRAM,
                'structured_scopes': {
                    'data': [
                        {
                            'id': '773',
                            'type': 'structured-scope',
                            'attributes': {
                                'asset_type': 'SOURCE_CODE',
                                'asset_identifier': 'https://github.com/bitwarden/clients',
                                'eligible_for_bounty': False,
                                'eligible_for_submission': True,
                                'instruction': 'Archived repos are out of scope.',
                                'max_severity': 'critical',
                            },
                        }
                    ]
                },
                'scope_exclusions': {'data': []},
                'weaknesses': {'data': []},
                'hacktivity': {'data': []},
            }
        )
        self.assertTrue(summary['ok'])
        self.assertEqual(summary['handle'], 'bitwarden')
        self.assertEqual(summary['name'], 'Bitwarden')
        self.assertEqual(summary['submission_state'], 'open')
        self.assertEqual(summary['structured_scope_count'], 1)
        self.assertEqual(summary['eligible_scope_count'], 1)
        self.assertEqual(summary['github_repo_hints'], ['bitwarden/clients'])

    def test_resolve_repo_to_program_skips_speculative_auth_error_before_match(self) -> None:
        client = h1api.HackerOneApiClient()

        def fake_program_get_raw(handle: str) -> dict:
            if handle == 'clients':
                raise h1api.HackerOneApiError(
                    'HackerOne API HTTP 401',
                    error_type='auth_error',
                    status=401,
                )
            if handle == 'bitwarden':
                return make_program_resource(
                    'bitwarden',
                    'Bitwarden',
                    'Source code is available at https://github.com/bitwarden/clients.',
                )
            raise h1api.HackerOneApiError('not found', status=404)

        with mock.patch.object(h1api, 'default_client', return_value=client):
            with mock.patch.object(client, 'program_get_raw', side_effect=fake_program_get_raw):
                result = h1api.resolve_repo_to_program('bitwarden/clients')

        self.assertTrue(result['ok'])
        self.assertEqual(result['match']['handle'], 'bitwarden')
        self.assertIn('clients', result['auth_skipped_handles'])
        self.assertIn('bitwarden', result['checked_handles'])

    def test_resolve_repo_to_program_keeps_best_match_when_later_probe_auth_fails(self) -> None:
        client = h1api.HackerOneApiClient()

        def fake_program_get_raw(handle: str) -> dict:
            if handle == 'example-api':
                return make_program_resource(
                    'example-api',
                    'Example API',
                    'Low Priority: https://github.com/example-api/example-api.github.io',
                )
            if handle == 'example-api.github.io':
                raise h1api.HackerOneApiError(
                    'HackerOne API HTTP 401',
                    error_type='auth_error',
                    status=401,
                )
            raise h1api.HackerOneApiError('not found', status=404)

        with mock.patch.object(h1api, 'default_client', return_value=client):
            with mock.patch.object(client, 'program_get_raw', side_effect=fake_program_get_raw):
                result = h1api.resolve_repo_to_program(
                    'example-api/example-api.github.io',
                    candidate_handles=['example-api'],
                )

        self.assertTrue(result['ok'])
        self.assertEqual(result['match']['handle'], 'example-api')
        self.assertIn('example-api.github.io', result['auth_skipped_handles'])


if __name__ == '__main__':
    unittest.main()
