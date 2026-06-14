from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MCP_DIR = ROOT / 'tools' / 'mcp'
sys.path.insert(0, str(MCP_DIR))

import hackerone_mcp_enhanced as h1mcp  # noqa: E402


class FakeClient:
    def __init__(self):
        self.calls = []

    def programs_list(self, **kwargs):
        self.calls.append(('programs_list', kwargs))
        return {'ok': True, 'items': [], 'page': {'number': 1, 'size': kwargs['page_size'], 'hasMore': False, 'next': None}}

    def report_intents_create(self, *, team_handle, description):
        self.calls.append(('report_intents_create', {'team_handle': team_handle, 'description': description}))
        return {'ok': True, 'report_intent': {'id': '1', 'team_handle': team_handle, 'description': description}}

    def raw_request(self, method, path, *, params=None, json_body=None, form_fields=None, file_paths=None):
        self.calls.append(
            (
                'raw_request',
                {
                    'method': method,
                    'path': path,
                    'params': params,
                    'json_body': json_body,
                    'form_fields': form_fields,
                    'file_paths': file_paths,
                },
            )
        )
        return {
            'ok': True,
            'method': method,
            'path': path,
            'params': params,
            'jsonBody': json_body,
            'formFields': form_fields,
            'filePaths': file_paths,
        }


class HackerOneMcpTests(unittest.TestCase):
    def test_tool_registry_contains_expected_families(self) -> None:
        names = {tool['name'] for tool in h1mcp.list_tools()}
        expected = {
            'auth.status',
            'programs.resolve_from_repo',
            'scopes.summary',
            'weaknesses.list',
            'reports.get',
            'payments.summary',
            'report_intents.create',
            'report_intent_attachments.upload',
            'raw.request',
        }
        self.assertTrue(expected.issubset(names))

    def test_programs_list_maps_camel_case_arguments(self) -> None:
        fake = FakeClient()
        with mock.patch.object(h1mcp, 'default_client', return_value=fake):
            result = h1mcp.call_tool('programs.list', {'pageSize': 5, 'offersBounties': True, 'openScope': False})
        self.assertTrue(result['ok'])
        self.assertEqual(
            fake.calls,
            [
                (
                    'programs_list',
                    {
                        'page': 1,
                        'page_size': 5,
                        'query': '',
                        'state': '',
                        'offers_bounties': True,
                        'open_scope': False,
                    },
                )
            ],
        )

    def test_report_intents_create_maps_arguments(self) -> None:
        fake = FakeClient()
        with mock.patch.object(h1mcp, 'default_client', return_value=fake):
            result = h1mcp.call_tool('report_intents.create', {'teamHandle': 'gitlab', 'description': 'draft body'})
        self.assertEqual(result['report_intent']['team_handle'], 'gitlab')
        self.assertEqual(
            fake.calls,
            [('report_intents_create', {'team_handle': 'gitlab', 'description': 'draft body'})],
        )

    def test_raw_request_passes_method_params_json_and_multipart_inputs(self) -> None:
        fake = FakeClient()
        with mock.patch.object(h1mcp, 'default_client', return_value=fake):
            result = h1mcp.call_tool(
                'raw.request',
                {
                    'method': 'PATCH',
                    'path': '/report_intents/123',
                    'params': {'page[size]': 1},
                    'jsonBody': {'data': {'type': 'report-intent'}},
                    'formFields': {'note': 'draft'},
                    'filePaths': ['/tmp/poc.txt'],
                },
            )
        self.assertTrue(result['ok'])
        self.assertEqual(
            fake.calls,
            [
                (
                    'raw_request',
                    {
                        'method': 'PATCH',
                        'path': '/report_intents/123',
                        'params': {'page[size]': 1},
                        'json_body': {'data': {'type': 'report-intent'}},
                        'form_fields': {'note': 'draft'},
                        'file_paths': ['/tmp/poc.txt'],
                    },
                )
            ],
        )


if __name__ == '__main__':
    unittest.main()
