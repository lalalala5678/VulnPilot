from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MCP_DIR = ROOT / 'tools' / 'mcp'
sys.path.insert(0, str(MCP_DIR))

import target_scout_runner as scout  # noqa: E402


class TargetScoutRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        tmp_root = Path(self.tmpdir.name)
        scout.LOG_DIR = tmp_root / 'target_scout'
        scout.RUNS_JSONL = scout.LOG_DIR / 'runs.jsonl'
        scout.LATEST_JSON = scout.LOG_DIR / 'latest.json'
        scout.OUT = tmp_root / 'latest_target_scout_summary.txt'
        scout.github_repo_check.cache_clear()
        scout.reports_contains.cache_clear()
        scout.ios_environment_support.cache_clear()

    def test_load_persistent_exclusions_extracts_repo_from_dict_entries(self) -> None:
        payload = {
            'schema': 'v1',
            'repos': [
                {'repo': 'Angular/Angular', 'source': 'done_run'},
                {'full_name': 'vercel/next.js'},
                'directus/directus',
            ],
        }
        with mock.patch.object(scout, 'load_json', return_value=payload):
            exclusions = scout.load_persistent_exclusions()
        self.assertIn('angular/angular', exclusions)
        self.assertIn('vercel/next.js', exclusions)
        self.assertIn('directus/directus', exclusions)

    def test_load_persistent_exclusions_includes_memory_block(self) -> None:
        memory_file = ROOT / 'tmp' / 'test_target_scout_memory.md'
        memory_file.parent.mkdir(parents=True, exist_ok=True)
        memory_file.write_text(
            '# MEMORY\n\n- 历史目标排除集需要长期记住：\n'
            '  - contentauth/c2pa-attacks\n'
            '  - apache/superset\n'
            '- 其他条目\n',
            encoding='utf-8',
        )
        self.addCleanup(lambda: memory_file.unlink(missing_ok=True))
        with mock.patch.object(scout, 'MEMORY_FILE', memory_file):
            with mock.patch.object(scout, 'load_json', return_value={}):
                exclusions = scout.load_persistent_exclusions()
        self.assertIn('contentauth/c2pa-attacks', exclusions)
        self.assertIn('apache/superset', exclusions)

    def test_github_repo_check_treats_not_found_as_nonfatal(self) -> None:
        completed = mock.Mock(returncode=1, stdout='', stderr='HTTP Error 404: Not Found')
        with mock.patch.object(scout.subprocess, 'run', return_value=completed):
            result = scout.github_repo_check('cloudflare/vinext-private')
        self.assertEqual(
            result,
            {'ok': False, 'repo': 'cloudflare/vinext-private', 'not_found': True},
        )

    def test_extract_h1_repo_hints_filters_invalid_entries(self) -> None:
        hints = scout._extract_h1_repo_hints(
            {
                'policy_github_repos': [
                    'https://github.com/vercel/next.js',
                    'bad value',
                    'cloudflare/vinext-private/',
                ]
            },
            {'summary': {'github_repo_hints': ['vercel/next.js', 'owner-only']}},
        )
        self.assertEqual(hints, ['vercel/next.js', 'cloudflare/vinext-private'])

    def test_extract_h1_urls_strips_markup_suffixes(self) -> None:
        urls = scout.extract_h1_urls(['See `https://hackerone.com/codeigniter>`_ for details.'])
        self.assertEqual(urls, ['https://hackerone.com/codeigniter'])

    def test_classify_submission_route_prefers_hackerone_when_confirmed(self) -> None:
        route = scout.classify_submission_route(
            {'security_policy_url': 'https://github.com/example/repo/security/policy'},
            {
                'official_h1_urls': ['https://hackerone.com/example'],
                'official_emails': [],
                'official_bounty_signal': False,
                'official_zdi_signal': False,
            },
            {'ok': True, 'match': {'handle': 'example', 'confidence': 0.93}},
            {
                'ok': True,
                'score': 82,
                'program_summary': {
                    'ok': True,
                    'handle': 'example',
                    'eligible_scope_count': 12,
                    'hacktivity_count': 15,
                    'critical_public_count': 1,
                    'high_public_count': 3,
                },
            },
        )
        self.assertEqual(route['priority_tier'], 'official_hackerone_or_bounty')
        self.assertEqual(route['submission_preference'], 'hackerone')
        self.assertEqual(route['bounty_preference_level'], 'high')
        self.assertGreaterEqual(route['route_signal_score'], 80)

    def test_classify_submission_route_downgrades_unverified_h1_program(self) -> None:
        route = scout.classify_submission_route(
            {'security_policy_url': 'https://github.com/example/repo/security/policy'},
            {
                'official_h1_urls': [],
                'official_emails': ['security@example.com'],
                'official_bounty_signal': False,
                'official_zdi_signal': False,
            },
            {'ok': True, 'match': {'handle': 'example', 'confidence': 0.92}},
            {
                'ok': True,
                'handle': 'example',
                'score': 80,
                'program_summary': {
                    'ok': True,
                    'handle': 'example',
                    'eligible_scope_count': 12,
                    'hacktivity_count': 15,
                    'critical_public_count': 1,
                    'high_public_count': 3,
                },
            },
        )
        self.assertEqual(route['priority_tier'], 'advisory_or_email')
        self.assertEqual(route['submission_preference'], 'email')
        self.assertEqual(route['bounty_preference_level'], 'low')
        self.assertTrue(any('缺少官方文档' in note for note in route['route_notes']))

    def test_classify_submission_route_downgrades_mismatched_official_h1_handle(self) -> None:
        route = scout.classify_submission_route(
            {'security_policy_url': 'https://github.com/example/repo/security/policy'},
            {
                'official_h1_urls': ['https://hackerone.com/trustmachines'],
                'official_emails': [],
                'official_bounty_signal': True,
                'official_zdi_signal': False,
            },
            {'ok': True, 'match': {'handle': 'hiro', 'confidence': 0.97}},
            {
                'ok': True,
                'score': 53,
                'program_summary': {
                    'ok': True,
                    'handle': 'hiro',
                    'eligible_scope_count': 0,
                    'hacktivity_count': 0,
                    'critical_public_count': 0,
                    'high_public_count': 0,
                },
            },
        )
        self.assertEqual(route['priority_tier'], 'advisory_or_email')
        self.assertEqual(route['submission_preference'], 'other_manual')
        self.assertTrue(any('不一致' in note for note in route['route_notes']))

    def test_rank_candidates_uses_selection_score_not_tier_only(self) -> None:
        ranked = scout.rank_candidates(
            [
                {
                    'repo': 'example/a',
                    'priority_tier': 'official_hackerone_or_bounty',
                    'selection_score': 64,
                    'route_signal_score': 80,
                    'github_signal_score': 48,
                    'stars': 100,
                },
                {
                    'repo': 'example/b',
                    'priority_tier': 'advisory_or_email',
                    'selection_score': 70,
                    'route_signal_score': 40,
                    'github_signal_score': 100,
                    'stars': 10000,
                },
            ]
        )
        self.assertEqual(ranked[0]['repo'], 'example/b')

    def test_select_assessment_candidates_prioritizes_h1_discovered_candidates(self) -> None:
        ranked_seed = [
            {'repo': f'example/non-h1-{idx}', 'discovery_sources': ['github_search']}
            for idx in range(scout.MAX_ENRICH_CANDIDATES - 1)
        ]
        ranked_seed.append({'repo': 'example/h1-late', 'discovery_sources': ['hackerone_program']})
        chosen = scout.select_assessment_candidates(ranked_seed)
        chosen_repos = [item['repo'] for item in chosen]
        self.assertIn('example/h1-late', chosen_repos)
        self.assertEqual(len(chosen), scout.MAX_ENRICH_CANDIDATES)

    def test_auditability_support_rejects_policy_only_security_repo(self) -> None:
        result = scout.auditability_support(
            {
                'repo': 'cosmos/security',
                'description': 'References, artifacts, policies and deliverables for maintenance and security',
                'topics': ['security'],
                'stars': 8,
                'latest_releases': [],
            }
        )
        self.assertFalse(result['ok'])
        self.assertIn('low-auditability', result['reason'])

    def test_auditability_support_keeps_real_security_product_repo(self) -> None:
        result = scout.auditability_support(
            {
                'repo': 'example/security-gateway',
                'description': 'Web gateway server platform for policy enforcement',
                'topics': ['security', 'gateway', 'server'],
                'stars': 1200,
                'latest_releases': [{'tag_name': 'v1.0.0'}],
            }
        )
        self.assertTrue(result['ok'])

    def test_auditability_support_rejects_archived_repo(self) -> None:
        result = scout.auditability_support(
            {
                'repo': 'blockstack/stacks-wallet',
                'description': 'Manage STX tokens and Stacking',
                'topics': ['wallet', 'electron'],
                'stars': 185,
                'latest_releases': [{'tag_name': 'v4.15.1'}],
                'archived': True,
            }
        )
        self.assertFalse(result['ok'])
        self.assertIn('archived', result['reason'])

    def test_native_platform_detects_ios_repo_suffix_token(self) -> None:
        self.assertEqual(scout.native_platform({'repo': 'hyperledger/iroha-ios'}), 'ios')

    def test_environment_support_rejects_ios_repo_when_xcode_missing(self) -> None:
        with mock.patch.object(
            scout,
            'ios_environment_support',
            return_value={'ok': False, 'reason': 'missing /Applications/Xcode*.app'},
        ):
            result = scout.environment_support({'repo': 'hyperledger/iroha-ios'})
        self.assertFalse(result['ok'])
        self.assertEqual(result['native_platform'], 'ios')
        self.assertIn('missing /Applications/Xcode*.app', result['reason'])

    def test_native_platform_detects_android_repo_suffix_token(self) -> None:
        self.assertEqual(scout.native_platform({'repo': 'foo/bar-android'}), 'android')

    def test_target_kind_maps_mruby_repo_to_library_sdk(self) -> None:
        self.assertEqual(
            scout.target_kind({'repo': 'mruby/mruby', 'description': 'lightweight Ruby implementation'}),
            'library_sdk',
        )

    def test_target_kind_maps_shopify_ess_repo_to_library_sdk(self) -> None:
        self.assertEqual(
            scout.target_kind({'repo': 'shopify/ess', 'description': 'enterprise script service library'}),
            'library_sdk',
        )

    def test_target_kind_maps_filament_repo_to_library_sdk(self) -> None:
        self.assertEqual(
            scout.target_kind({'repo': 'filamentphp/filament', 'description': 'Laravel admin panel toolkit'}),
            'library_sdk',
        )

    def test_target_kind_maps_staking_v0_1_repo_to_library_sdk(self) -> None:
        self.assertEqual(
            scout.target_kind({'repo': 'smartcontractkit/staking-v0.1', 'description': 'Chainlink staking smart contracts'}),
            'library_sdk',
        )

    def test_target_kind_maps_fabric_protos_go_repo_to_library_sdk(self) -> None:
        self.assertEqual(
            scout.target_kind({'repo': 'hyperledger/fabric-protos-go', 'description': 'protobuf bindings'}),
            'library_sdk',
        )

    def test_target_kind_maps_zola_repo_to_native_app(self) -> None:
        self.assertEqual(
            scout.target_kind({'repo': 'getzola/zola', 'description': 'single-binary static site generator CLI'}),
            'native_app',
        )

    def test_discover_from_github_paginates_when_first_page_is_excluded(self) -> None:
        responses = {
            ('topic:web-framework stars:>5000 archived:false', 1): {
                'results': [
                    {'repo': 'angular/angular'},
                    {'repo': 'vercel/next.js'},
                ]
                + [
                    {'repo': f'example/excluded-{idx}'}
                    for idx in range(scout.GITHUB_DISCOVERY_PER_QUERY - 2)
                ]
            },
            ('topic:web-framework stars:>5000 archived:false', 2): {
                'results': [
                    {'repo': 'gobuffalo/buffalo', 'score': 10, 'stars': 8376},
                    {'repo': 'javalin/javalin', 'score': 9, 'stars': 8253},
                ]
            },
        }

        def fake_search(query: str, per_page: int = 8, page: int = 1) -> dict:
            self.assertEqual(per_page, scout.GITHUB_DISCOVERY_PER_QUERY)
            return responses[(query, page)]

        with mock.patch.object(scout, 'GITHUB_SEARCH_QUERIES', ['topic:web-framework stars:>5000 archived:false']):
            with mock.patch.object(scout, 'GITHUB_DISCOVERY_PAGE_LIMIT', 3):
                with mock.patch.object(scout, 'GITHUB_DISCOVERY_SOFT_TARGET', 1):
                    with mock.patch.object(scout, 'DOMESTIC_ENTERPRISE_MODE', False):
                        with mock.patch.object(scout, 'github_scout_search', side_effect=fake_search) as mocked_search:
                            with mock.patch.object(scout, 'reports_contains', return_value=False):
                                discovered = scout.discover_from_github(
                                    'run-1',
                                    {'angular/angular', 'vercel/next.js'}
                                    | {f'example/excluded-{idx}' for idx in range(scout.GITHUB_DISCOVERY_PER_QUERY - 2)},
                                )
        self.assertIn('gobuffalo/buffalo', discovered)
        self.assertIn('javalin/javalin', discovered)
        self.assertEqual(
            mocked_search.call_args_list,
            [
                mock.call('topic:web-framework stars:>5000 archived:false', per_page=scout.GITHUB_DISCOVERY_PER_QUERY, page=1),
                mock.call('topic:web-framework stars:>5000 archived:false', per_page=scout.GITHUB_DISCOVERY_PER_QUERY, page=2),
            ],
        )

    def test_select_best_candidate_prefers_official_hackerone_when_present(self) -> None:
        ranked = [
            {
                'repo': 'example/advisory',
                'priority_tier': 'advisory_or_email',
                'submission_preference': 'other_manual',
                'selection_score': 92,
            },
            {
                'repo': 'example/h1',
                'priority_tier': 'official_hackerone_or_bounty',
                'submission_preference': 'hackerone',
                'selection_score': 88,
            },
        ]
        best = scout.select_best_candidate(ranked)
        self.assertEqual(best['repo'], 'example/h1')

    def test_build_summary_includes_required_output_fields(self) -> None:
        summary = scout.build_summary(
            {
                'repo': 'example/repo',
                'target_kind': 'web_platform',
                'priority_tier': 'official_hackerone_or_bounty',
                'submission_preference': 'hackerone',
                'submission_preference_rationale': '已通过官方与 API 双证据确认。',
                'bounty_preference_level': 'high',
                'selection_score': 88,
                'github_signal_score': 86,
                'route_signal_score': 90,
                'discovery_sources': ['github_search', 'hackerone_program'],
                'stars': 1000,
                'forks': 100,
                'watchers': 10,
                'contributors_estimate': 42,
                'pushed_at': '2026-04-18T00:00:00Z',
                'homepage': 'https://example.com',
                'security_policy_url': 'https://github.com/example/repo/security/policy',
                'repo_evidence': {'official_h1_urls': ['https://hackerone.com/example'], 'official_emails': ['security@example.com']},
                'route_evidence': ['HackerOne API 高置信匹配'],
                'route_notes': [],
                'latest_releases': [{'tag_name': 'v1.2.3'}],
            },
            '本轮已有第一优先目标。',
        )
        self.assertIn('priority_tier：official_hackerone_or_bounty', summary)
        self.assertIn('submission_preference：hackerone', summary)
        self.assertIn('bounty_preference_level：high', summary)
        self.assertIn('GitHub / HackerOne 加权信号（GitHub 10% / Route 90%）', summary)


if __name__ == '__main__':
    unittest.main()
