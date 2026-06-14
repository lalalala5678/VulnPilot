import importlib.util
import json
import os
import tempfile
import unittest
import datetime as dt
from pathlib import Path
from unittest import mock

raise unittest.SkipTest(
    "legacy self-iteration runtime-log contract tests are retained for reference; "
    "they depend on local historical runtime artifacts not included in the public release"
)

ROOT = Path(__file__).resolve().parents[1]


def load_runtime_logging_module():
    spec = importlib.util.spec_from_file_location("runtime_logging_under_test", ROOT / "runtime_logging.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class RuntimeLoggingTests(unittest.TestCase):
    def setUp(self):
        self.module = load_runtime_logging_module()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        os.environ["OPENCLAW_WORKSPACE"] = str(self.tmp)
        os.environ["OPENCLAW_RUNTIME_LOG_ROOT"] = str(self.tmp / "state" / "runtime_logs")
        os.environ["OPENCLAW_DISABLE_CODEX_SUGGESTIONS"] = "1"

    def tearDown(self):
        os.environ.pop("OPENCLAW_WORKSPACE", None)
        os.environ.pop("OPENCLAW_RUNTIME_LOG_ROOT", None)
        os.environ.pop("OPENCLAW_DISABLE_CODEX_SUGGESTIONS", None)
        self.tmpdir.cleanup()

    def test_create_append_and_finalize_session(self):
        session = self.module.create_session("watchdog", run_id="run-1", meta={"repo": "owner/repo"})
        self.module.append_event(session, "info", "hello", {"stage": "REPORT"})
        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            suggestion = self.module.finalize_session(session, "ok", "done")

        self.assertTrue(session.exists())
        self.assertFalse(session.with_suffix(".meta.json").exists())
        self.assertEqual(suggestion["source"], "fallback")
        lines = session.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(lines), 4)
        parsed = [json.loads(line) for line in lines]
        self.assertEqual(parsed[0]["message"], "session started")
        self.assertEqual(parsed[0]["context"]["task"], "watchdog")
        self.assertEqual(parsed[1]["message"], "hello")
        self.assertEqual(parsed[2]["message"], "agent suggestion")
        self.assertEqual(parsed[2]["context"]["headline"], suggestion["headline"])
        self.assertEqual(parsed[2]["context"]["record"]["fingerprint"], suggestion["fingerprint"])
        self.assertEqual(parsed[2]["context"]["record"]["category"], suggestion["category"])
        self.assertEqual(parsed[3]["message"], "session finished")
        feed = self.module.suggestion_feed_path()
        self.assertTrue(feed.exists())
        feed_entries = [json.loads(line) for line in feed.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(feed_entries), 1)
        self.assertEqual(feed_entries[0]["fingerprint"], suggestion["fingerprint"])
        self.assertEqual(feed_entries[0]["record"]["session_path"], str(session))

    def test_create_session_prunes_logs_when_no_recent_stamp_exists(self):
        with mock.patch.object(self.module, "prune_old_logs_if_due", wraps=self.module.prune_old_logs_if_due) as wrapped:
            session = self.module.create_session("watchdog", run_id="run-1", meta={"repo": "owner/repo"})

        self.assertTrue(session.exists())
        self.assertEqual(wrapped.call_count, 1)
        stamp_path = self.module.prune_stamp_path()
        self.assertTrue(stamp_path.exists())

    def test_create_session_skips_prune_when_recent_stamp_exists(self):
        stamp_path = self.module.prune_stamp_path()
        stamp_path.parent.mkdir(parents=True, exist_ok=True)
        stamp_path.write_text(dt.datetime.now(dt.timezone.utc).isoformat() + "\n", encoding="utf-8")

        with mock.patch.object(self.module, "prune_old_logs", wraps=self.module.prune_old_logs) as prune_mock:
            session = self.module.create_session("watchdog", run_id="run-2", meta={"repo": "owner/repo"})

        self.assertTrue(session.exists())
        self.assertEqual(prune_mock.call_count, 0)

    def test_finalize_session_status_view_skips_codex_suggestion(self):
        session = self.module.create_session("vuln_pipeline_status", run_id="run-1", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", wraps=self.module.codex_suggestion) as codex_mock:
            suggestion = self.module.finalize_session(
                session,
                "ok",
                "status rendered",
                extra_meta={"snapshot_kind": "status_view"},
            )

        self.assertEqual(codex_mock.call_count, 0)
        self.assertEqual(suggestion["source"], "fallback")
        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(parsed[-1]["message"], "session finished")
        self.assertEqual(parsed[-1]["context"]["suggestion_pipeline"], "skipped")

    def test_finalize_session_target_collection_task_skips_codex_suggestion(self):
        session = self.module.create_session("target_collection_autostart", run_id="run-1", meta={"source": "autonomous_loop"})

        with mock.patch.object(self.module, "codex_suggestion", wraps=self.module.codex_suggestion) as codex_mock:
            suggestion = self.module.finalize_session(
                session,
                "ok",
                "autostart checked",
                extra_meta={"decision": "noop", "reason_code": "active_run_exists"},
            )

        self.assertEqual(codex_mock.call_count, 0)
        self.assertEqual(suggestion["source"], "fallback")
        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(parsed[-1]["context"]["suggestion_pipeline"], "skipped")

    def test_update_session_meta_merges_incremental_collect_summary(self):
        session = self.module.create_session("self_iterate_collect", run_id="run-1", meta={"repo": "owner/repo"})

        updated = self.module.update_session_meta(
            session,
            {
                "collect_summary": {
                    "board_path": "/tmp/board.json",
                    "payload_path": "/tmp/payload.json",
                    "board_generated_at": "2026-03-17T06:00:00+00:00",
                    "board_snapshot_source": "persisted_board_snapshot",
                    "board_watermark": "2026-03-17T06:00:00+00:00",
                    "input_watermark": "2026-03-17T06:00:00+00:00",
                    "review_input_source": "self_iterate_collect",
                    "watermark_source": "board_generated_at",
                    "board_stats": {
                        "open_group_count": 3,
                        "covered_group_count": 1,
                    },
                    "counts": {
                        "open": 3,
                        "covered": 1,
                        "actionable": 2,
                        "low_signal": 1,
                    },
                    "open_group_count": 3,
                    "covered_group_count": 1,
                    "actionable_group_count": 2,
                    "low_signal_group_count": 1,
                },
                "input_watermark": "2026-03-17T06:00:00+00:00",
            },
        )

        reloaded = self.module.load_session_meta(session)
        self.assertEqual(updated["meta"]["input_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(reloaded["task"], "self_iterate_collect")
        self.assertEqual(reloaded["run_id"], "run-1")
        self.assertEqual(reloaded["meta"]["collect_summary"]["board_path"], "/tmp/board.json")
        self.assertEqual(reloaded["meta"]["collect_summary"]["generated_at"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(reloaded["meta"]["collect_summary"]["board_snapshot_source"], "persisted_board_snapshot")
        self.assertEqual(reloaded["meta"]["collect_summary"]["input_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(reloaded["meta"]["collect_summary"]["watermark_source"], "board_generated_at")
        self.assertEqual(reloaded["meta"]["collect_summary"]["open_group_count"], 3)
        self.assertEqual(reloaded["meta"]["collect_summary"]["board_stats"]["open_group_count"], 3)
        self.assertEqual(reloaded["meta"]["collect_summary"]["counts"]["open"], 3)
        self.assertEqual(reloaded["meta"]["collect_summary"]["input_baseline"]["current"]["board_path"], "/tmp/board.json")
        self.assertEqual(reloaded["meta"]["collect_summary"]["input_baseline"]["current"]["payload_path"], "/tmp/payload.json")
        self.assertEqual(
            reloaded["meta"]["collect_summary"]["input_baseline"]["current"]["board_generated_at"],
            "2026-03-17T06:00:00+00:00",
        )
        self.assertEqual(reloaded["meta"]["collect_summary"]["input_baseline"]["current"]["counts"]["covered"], 1)
        self.assertEqual(reloaded["meta"]["input_baseline"]["current"]["board_stats"]["open_group_count"], 3)
        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(parsed[-1]["message"], "session meta updated")
        self.assertEqual(parsed[-1]["context"]["meta"]["collect_summary"]["payload_path"], "/tmp/payload.json")

    def test_update_session_meta_preserves_existing_collect_summary_fields_on_partial_update(self):
        session = self.module.create_session("self_iterate_collect", run_id="run-1", meta={"repo": "owner/repo"})
        self.module.update_session_meta(
            session,
            {
                "collect_summary": {
                    "board_path": "/tmp/board.json",
                    "payload_path": "/tmp/payload.json",
                    "open_group_count": 3,
                    "input_watermark": "2026-03-17T06:00:00+00:00",
                }
            },
        )

        updated = self.module.update_session_meta(
            session,
            {
                "collect_summary": {
                    "previous_board_path": "/tmp/board-prev.json",
                    "previous_payload_path": "/tmp/payload-prev.json",
                    "previous_input_watermark": "2026-03-16T06:00:00+00:00",
                    "board_watermark": "2026-03-17T06:00:00+00:00",
                    "previous_board_watermark": "2026-03-16T06:00:00+00:00",
                }
            },
        )

        reloaded = self.module.load_session_meta(session)
        collect_summary = reloaded["meta"]["collect_summary"]
        self.assertEqual(updated["meta"]["collect_summary"]["board_path"], "/tmp/board.json")
        self.assertEqual(collect_summary["payload_path"], "/tmp/payload.json")
        self.assertEqual(collect_summary["input_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(collect_summary["open_group_count"], 3)
        self.assertEqual(collect_summary["previous_board_path"], "/tmp/board-prev.json")
        self.assertEqual(collect_summary["previous_payload_path"], "/tmp/payload-prev.json")
        self.assertEqual(collect_summary["previous_generated_at"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(collect_summary["previous_board_generated_at"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(collect_summary["previous_input_watermark"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(collect_summary["board_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(collect_summary["previous_board_watermark"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(collect_summary["previous_summary"]["board_path"], "/tmp/board-prev.json")
        self.assertEqual(collect_summary["previous_collect_summary"]["payload_path"], "/tmp/payload-prev.json")
        self.assertEqual(collect_summary["input_baseline"]["current"]["board_path"], "/tmp/board.json")
        self.assertEqual(collect_summary["input_baseline"]["previous"]["board_path"], "/tmp/board-prev.json")
        self.assertEqual(collect_summary["input_baseline"]["previous"]["payload_path"], "/tmp/payload-prev.json")
        self.assertEqual(
            collect_summary["input_baseline"]["previous"]["review_input_source"],
            "self_iterate_collect",
        )
        self.assertEqual(
            collect_summary["input_baseline"]["previous"]["input_watermark"],
            "2026-03-16T06:00:00+00:00",
        )
        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(parsed[-1]["context"]["meta"]["collect_summary"]["previous_board_path"], "/tmp/board-prev.json")

    def test_update_session_meta_synthesizes_shared_verdict_receipt(self):
        session = self.module.create_session("vuln_pipeline_run", run_id="run-1", meta={"repo": "owner/repo"})

        updated = self.module.update_session_meta(
            session,
            {
                "shared_verdict_receipt": {
                    "schema_version": 1,
                    "receipt_kind": "shared_verdict_receipt",
                    "run_id": "run-1",
                    "repo": "owner/repo",
                    "stage": "DEPLOY",
                    "window_started_at": "2026-03-17T06:00:00+00:00",
                    "window_ended_at": "2026-03-17T06:00:05+00:00",
                    "observation_window": {
                        "window_started_at": "2026-03-17T06:00:00+00:00",
                        "window_ended_at": "2026-03-17T06:00:05+00:00",
                        "duration_ms": 5000,
                    },
                    "observation_envelope_kind": "shared_observation_envelope",
                    "final_url": "http://127.0.0.1:9080/admin",
                    "redirect_chain": ["http://127.0.0.1:9080/admin"],
                    "status_family": "2xx",
                    "observed_state": "deploy_verdict_confirmed",
                    "verdict": "pass",
                    "conflict_reason": "mixed_evidence pass=3 fail=1",
                    "observation_producers": ["browser_probe"],
                    "observation_summary": {
                        "total": 1,
                        "verdict_counts": {"pass": 1},
                        "producer_counts": {"browser_probe": 1},
                    },
                    "focus_observation": {
                        "source_name": "browser_probe",
                        "probe_kind": "browser",
                        "url_role": "management_page",
                    },
                    "next_stage": "HEALTHCHECK",
                    "stage_transition_target": "HEALTHCHECK",
                    "stage_transition_ready": True,
                    "shared_observation_envelope_path": "/tmp/shared-observation-envelope.json",
                    "observations": [
                        {
                            "source_name": "browser_probe",
                            "probe_kind": "browser",
                            "url": "http://127.0.0.1:9080/admin",
                            "final_url": "http://127.0.0.1:9080/admin",
                            "redirect_chain": ["http://127.0.0.1:9080/admin"],
                            "window_started_at": "2026-03-17T06:00:00+00:00",
                            "window_ended_at": "2026-03-17T06:00:05+00:00",
                            "status_family": "2xx",
                            "observed_state": "management_page_reachable",
                            "verdict": "pass",
                        }
                    ],
                }
            },
        )

        reloaded = self.module.load_session_meta(session)
        self.assertEqual(updated["meta"]["coverage_key"], "shared_verdict_receipt")
        self.assertEqual(updated["meta"]["template_id"], "fallback.shared_verdict_receipt")
        self.assertEqual(updated["meta"]["canonical_coverage_key"], "shared_verdict_receipt")
        self.assertEqual(updated["meta"]["canonical_template_id"], "fallback.shared_verdict_receipt")
        self.assertEqual(updated["meta"]["source_kind"], "shared_observation_envelope")
        self.assertEqual(updated["meta"]["fallback_origin"], "shared_observation_envelope")
        self.assertEqual(updated["meta"]["window_started_at"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(updated["meta"]["shared_verdict_receipt"]["verdict"], "pass")
        self.assertEqual(updated["meta"]["shared_verdict_receipt"]["observed_state"], "deploy_verdict_confirmed")
        self.assertEqual(updated["meta"]["shared_verdict_receipt"]["failure_origin"], "none")
        self.assertEqual(updated["meta"]["shared_verdict_receipt"]["blocking"]["level"], "none")
        self.assertEqual(updated["meta"]["shared_verdict_receipt"]["confidence_weight"], 0.88)
        self.assertEqual(updated["meta"]["next_stage"], "HEALTHCHECK")
        self.assertEqual(updated["meta"]["stage_transition_target"], "HEALTHCHECK")
        self.assertTrue(updated["meta"]["stage_transition_ready"])
        self.assertEqual(updated["meta"]["observation_producers"], ["browser_probe"])
        self.assertEqual(updated["meta"]["observation_envelope_kind"], "shared_observation_envelope")
        self.assertEqual(updated["meta"]["shared_observation_envelope_path"], "/tmp/shared-observation-envelope.json")
        self.assertEqual(updated["meta"]["shared_observation_envelope"]["coverage_key"], "shared_observation_envelope")
        self.assertEqual(updated["meta"]["shared_observation_envelope"]["shared_observation_envelope_path"], "/tmp/shared-observation-envelope.json")
        self.assertEqual(updated["meta"]["failure_origin"], "none")
        self.assertEqual(updated["meta"]["blocking"]["level"], "none")
        self.assertEqual(updated["meta"]["confidence_weight"], 0.88)
        self.assertEqual(updated["meta"]["source_path"], "/tmp/shared-observation-envelope.json")
        self.assertEqual(updated["meta"]["observation_window"]["duration_ms"], 5000)
        self.assertEqual(updated["meta"]["observation_summary"]["producer_counts"]["browser_probe"], 1)
        self.assertEqual(updated["meta"]["focus_observation"]["url_role"], "management_page")
        self.assertEqual(reloaded["meta"]["shared_verdict_receipt"]["final_url"], "http://127.0.0.1:9080/admin")
        self.assertEqual(reloaded["meta"]["shared_verdict_receipt"]["coverage_families"][0], "shared_verdict_receipt")

    def test_update_session_meta_synthesizes_stage_receipt_from_path_hint(self):
        session = self.module.create_session("self_iterate_execute", run_id="run-1", meta={"repo": "owner/repo"})
        receipt_path = self.tmp / "self_iterate_execute_stage_receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "receipt_kind": "stage_receipt",
                    "snapshot_kind": "stage_receipt",
                    "run_id": "run-1",
                    "repo": "owner/repo",
                    "stage": "SELF_ITERATE_EXECUTE",
                    "next_stage": "SELF_ITERATE_VERIFY",
                    "stage_transition_target": "SELF_ITERATE_VERIFY",
                    "stage_transition_ready": True,
                    "schedulable_contract": {
                        "contract_kind": "stage_schedulable_contract",
                        "stage": "SELF_ITERATE_EXECUTE",
                        "next_stage": "SELF_ITERATE_VERIFY",
                        "input_watermark": "plan-watermark",
                        "consumed_through": "plan-finished",
                        "queue_exhausted": False,
                    },
                    "input_watermark": "plan-watermark",
                    "consumed_through": "plan-finished",
                    "queue_exhausted": False,
                    "confirmed_artifact_name": "execute",
                    "confirmed_artifact_path": "/tmp/self_iterate_execute.json",
                    "confirmed_artifact_kind": "self_iterate_execute",
                    "confirmed_pass_object": {"execute_path": "/tmp/self_iterate_execute.json"},
                    "consumed_inputs": [
                        {
                            "artifact_name": "plan",
                            "canonical_key": "self_iterate_plan",
                            "source_path": "/tmp/self_iterate_plan_stage_receipt.json",
                            "source_kind": "stage_receipt",
                        }
                    ],
                    "evidence_path_summary": {
                        "count": 2,
                        "paths": [
                            "/tmp/self_iterate_plan_stage_receipt.json",
                            "/tmp/self_iterate_execute.json",
                        ],
                        "primary_path": "/tmp/self_iterate_plan_stage_receipt.json",
                    },
                    "evidence_paths": [
                        "/tmp/self_iterate_plan_stage_receipt.json",
                        "/tmp/self_iterate_execute.json",
                    ],
                    "deterministic_override": {"applied": False, "strategy": "additive_compatible_auto_execute"},
                    "completion_token": "execute-finished",
                    "previous_completion_token": "plan-finished",
                    "entity_identity_contract": {
                        "contract_kind": "entity_identity_contract",
                        "canonical_coverage_key": "entity_identity_contract",
                        "coverage_key": "entity_identity_contract",
                        "canonical_template_id": "fallback.entity_identity_contract",
                        "template_id": "fallback.entity_identity_contract",
                        "coverage_families": [
                            "entity_identity_contract",
                            "stable_entity_handoff",
                        ],
                        "template_families": [
                            "fallback.entity_identity_contract",
                            "fallback.stable_entity_handoff",
                        ],
                        "resolution_coverage_aliases": [
                            "entity_identity_contract",
                            "stable_entity_handoff",
                        ],
                        "resolution_template_aliases": [
                            "fallback.entity_identity_contract",
                            "fallback.stable_entity_handoff",
                        ],
                        "entity_id": "self_iterate_pipeline_run:1234abcd5678ef90",
                        "entity_kind": "self_iterate_pipeline_run",
                        "external_id": "run-1",
                        "external_ids": [
                            {"kind": "run_id", "value": "run-1"},
                            {"kind": "repo", "value": "owner/repo"},
                        ],
                        "upstream_receipt_path": "/tmp/self_iterate_plan_stage_receipt.json",
                        "completion_token": "execute-finished",
                    },
                    "entity_id": "self_iterate_pipeline_run:1234abcd5678ef90",
                    "entity_kind": "self_iterate_pipeline_run",
                    "external_id": "run-1",
                    "external_ids": [
                        {"kind": "run_id", "value": "run-1"},
                        {"kind": "repo", "value": "owner/repo"},
                    ],
                    "upstream_receipt_path": "/tmp/self_iterate_plan_stage_receipt.json",
                    "lineage": {
                        "mode": "stage_receipt_handoff",
                        "parent_stage": "SELF_ITERATE_PLAN",
                        "parent_receipt_path": "/tmp/self_iterate_plan_stage_receipt.json",
                        "parent_completion_token": "plan-finished",
                        "entity_id": "self_iterate_pipeline_run:1234abcd5678ef90",
                        "entity_kind": "self_iterate_pipeline_run",
                        "external_id": "run-1",
                        "external_ids": [
                            {"kind": "run_id", "value": "run-1"},
                            {"kind": "repo", "value": "owner/repo"},
                        ],
                        "upstream_receipt_path": "/tmp/self_iterate_plan_stage_receipt.json",
                        "completion_token": "execute-finished",
                    },
                    "lineage_mode": "stage_receipt_handoff",
                    "lineage_parent_stage": "SELF_ITERATE_PLAN",
                    "lineage_parent_receipt_path": "/tmp/self_iterate_plan_stage_receipt.json",
                    "lineage_parent_completion_token": "plan-finished",
                    "next_stage_conclusion_field": "execute_conclusion",
                    "execute_conclusion": "noop",
                    "stage_receipt_path": str(receipt_path),
                    "source_path": str(receipt_path),
                    "source_kind": "stage_receipt",
                    "fallback_origin": "stage_receipt",
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        updated = self.module.update_session_meta(
            session,
            {
                "snapshot_kind": "self_iterate_execute",
                "stage_receipt_path": str(receipt_path),
                "source_kind": "stage_receipt",
            },
        )

        reloaded = self.module.load_session_meta(session)
        self.assertEqual(updated["meta"]["stage_receipt"]["stage"], "SELF_ITERATE_EXECUTE")
        self.assertEqual(updated["meta"]["confirmed_artifact_name"], "execute")
        self.assertEqual(updated["meta"]["confirmed_artifact_path"], "/tmp/self_iterate_execute.json")
        self.assertEqual(updated["meta"]["next_stage_conclusion_field"], "execute_conclusion")
        self.assertEqual(updated["meta"]["completion_token"], "execute-finished")
        self.assertEqual(updated["meta"]["consumed_inputs"][0]["source_kind"], "stage_receipt")
        self.assertEqual(updated["meta"]["lineage_parent_stage"], "SELF_ITERATE_PLAN")
        self.assertEqual(updated["meta"]["lineage_parent_receipt_path"], "/tmp/self_iterate_plan_stage_receipt.json")
        self.assertEqual(updated["meta"]["stage_receipt"]["lineage"]["parent_completion_token"], "plan-finished")
        self.assertEqual(updated["meta"]["input_watermark"], "plan-watermark")
        self.assertEqual(updated["meta"]["consumed_through"], "plan-finished")
        self.assertFalse(updated["meta"]["queue_exhausted"])
        self.assertEqual(updated["meta"]["stage_receipt"]["schedulable_contract"]["next_stage"], "SELF_ITERATE_VERIFY")
        self.assertIn("stage_schedulable_contract", updated["meta"]["coverage_families"])
        self.assertIn("stage_schedulable_contract", updated["meta"]["resolution_coverage_aliases"])
        self.assertIn("fallback.stage_schedulable_contract", updated["meta"]["resolution_template_aliases"])
        self.assertEqual(updated["meta"]["entity_id"], "self_iterate_pipeline_run:1234abcd5678ef90")
        self.assertEqual(updated["meta"]["entity_kind"], "self_iterate_pipeline_run")
        self.assertEqual(updated["meta"]["external_id"], "run-1")
        self.assertEqual(updated["meta"]["upstream_receipt_path"], "/tmp/self_iterate_plan_stage_receipt.json")
        self.assertIn("stable_entity_handoff", updated["meta"]["coverage_families"])
        self.assertIn("entity_identity_contract", updated["meta"]["resolution_coverage_aliases"])
        self.assertEqual(
            updated["meta"]["stage_receipt"]["lineage"]["entity_id"],
            "self_iterate_pipeline_run:1234abcd5678ef90",
        )
        self.assertEqual(reloaded["meta"]["stage_receipt"]["stage_receipt_path"], str(receipt_path))
        self.assertEqual(reloaded["meta"]["evidence_path_summary"]["count"], 2)
        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(parsed[-1]["message"], "session meta updated")
        self.assertEqual(parsed[-1]["context"]["meta"]["stage_receipt"]["stage"], "SELF_ITERATE_EXECUTE")

    def test_update_session_meta_synthesizes_failure_receipt_from_path_hint(self):
        session = self.module.create_session("task_watchdog", run_id="run-1", meta={"repo": "owner/repo"})
        receipt_path = self.tmp / "self_iterate_report_failure_receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "receipt_kind": "failure_receipt",
                    "snapshot_kind": "failure_receipt",
                    "run_id": "run-1",
                    "repo": "owner/repo",
                    "stage": "SELF_ITERATE_REPORT",
                    "decision": "deferred",
                    "outcome": "blocked",
                    "failure_reason": "brief missing",
                    "schedulable_contract": {
                        "contract_kind": "stage_schedulable_contract",
                        "stage": "SELF_ITERATE_REPORT",
                        "next_stage": "SELF_ITERATE_REPORT",
                        "input_watermark": "report-watermark",
                        "consumed_through": "report-finished",
                        "queue_exhausted": False,
                        "blocking_key": "codex:dependency_capacity_blocked",
                        "dependency_name": "codex",
                        "next_eligible_at": "2026-03-20T04:00:00+00:00",
                        "retry_after_seconds": 180,
                    },
                    "blocking_key": "codex:dependency_capacity_blocked",
                    "dependency_name": "codex",
                    "next_eligible_at": "2026-03-20T04:00:00+00:00",
                    "retry_after_seconds": 180,
                    "artifact_paths": {"report_path": "/tmp/self_iterate_report.json"},
                    "artifact_sources": {
                        "report_path": {
                            "canonical_key": "report_path",
                            "source_path": "/tmp/self_iterate_report.json",
                            "source_kind": "artifact_key",
                            "fallback_origin": "artifact_paths",
                            "legacy_alias": "",
                            "missing_reason": "",
                        }
                    },
                    "canonical_artifact_sources": {
                        "failure_receipt_path": {
                            "canonical_key": "failure_receipt_path",
                            "source_path": str(receipt_path),
                            "source_kind": "failure_receipt",
                            "fallback_origin": "failure_receipt",
                            "legacy_alias": "",
                            "missing_reason": "",
                        }
                    },
                    "critical_artifact_path": "/tmp/self_iterate_report.json",
                    "timeout_seconds": 900,
                    "stdout_tail": "stdout tail",
                    "stderr_tail": "stderr tail",
                    "raw_output_tail": "stdout tail\nstderr tail",
                    "lineage": {
                        "mode": "stage_receipt_handoff",
                        "parent_stage": "SELF_ITERATE_VERIFY",
                        "parent_receipt_path": "/tmp/self_iterate_verify_stage_receipt.json",
                        "parent_completion_token": "verify-finished",
                    },
                    "lineage_mode": "stage_receipt_handoff",
                    "lineage_parent_stage": "SELF_ITERATE_VERIFY",
                    "lineage_parent_receipt_path": "/tmp/self_iterate_verify_stage_receipt.json",
                    "lineage_parent_completion_token": "verify-finished",
                    "failure_receipt_path": str(receipt_path),
                    "source_path": str(receipt_path),
                    "source_kind": "failure_receipt",
                    "fallback_origin": "SELF_ITERATE_REPORT",
                    "watchdog_receipt_contract": {
                        "schema_version": 2,
                        "contract_kind": "watchdog_failure_receipt_contract",
                        "stage": "SELF_ITERATE_REPORT",
                        "decision": "deferred",
                        "outcome": "blocked",
                        "failure_reason": "brief missing",
                        "reason_code": "report_finalize_failed",
                        "failure_class": "artifact_recovery",
                        "watchdog_repair_policy": "restart_stage_from_watchdog_failure_receipt",
                        "local_verdict": "watchdog_repairable",
                        "next_action": "restart:SELF_ITERATE_REPORT",
                        "repairable": True,
                        "restart_stage": "SELF_ITERATE_REPORT",
                        "critical_artifact_path": "/tmp/self_iterate_report.json",
                        "failure_receipt_path": str(receipt_path),
                        "stage_runtime_contract": {
                            "attempt_id": "report-1",
                            "completion_token": "report-failed",
                        },
                        "failure_signature": "sig-1234",
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        updated = self.module.update_session_meta(
            session,
            {
                "failure_receipt_path": str(receipt_path),
                "source_kind": "failure_receipt",
            },
        )
        reloaded = self.module.load_session_meta(session)

        self.assertEqual(updated["meta"]["failure_receipt"]["stage"], "SELF_ITERATE_REPORT")
        self.assertEqual(updated["meta"]["reason_code"], "report_finalize_failed")
        self.assertEqual(updated["meta"]["failure_class"], "artifact_recovery")
        self.assertEqual(updated["meta"]["watchdog_repair_policy"], "restart_stage_from_watchdog_failure_receipt")
        self.assertEqual(updated["meta"]["local_verdict"], "watchdog_repairable")
        self.assertEqual(updated["meta"]["next_action"], "restart:SELF_ITERATE_REPORT")
        self.assertEqual(updated["meta"]["failure_signature"], "sig-1234")
        self.assertEqual(updated["meta"]["next_stage"], "SELF_ITERATE_REPORT")
        self.assertEqual(updated["meta"]["input_watermark"], "report-watermark")
        self.assertEqual(updated["meta"]["consumed_through"], "report-finished")
        self.assertFalse(updated["meta"]["queue_exhausted"])
        self.assertEqual(updated["meta"]["dependency_name"], "codex")
        self.assertEqual(updated["meta"]["next_eligible_at"], "2026-03-20T04:00:00+00:00")
        self.assertEqual(updated["meta"]["retry_after_seconds"], 180)
        self.assertEqual(updated["meta"]["failure_receipt"]["schedulable_contract"]["blocking_key"], "codex:dependency_capacity_blocked")
        self.assertIn("stage_schedulable_contract", updated["meta"]["resolution_coverage_aliases"])
        self.assertIn("fallback.stage_schedulable_contract", updated["meta"]["resolution_template_aliases"])
        self.assertEqual(updated["meta"]["stage_runtime_contract"]["attempt_id"], "report-1")
        self.assertEqual(updated["meta"]["timeout_seconds"], 900)
        self.assertEqual(updated["meta"]["stdout_tail"], "stdout tail")
        self.assertEqual(updated["meta"]["stderr_tail"], "stderr tail")
        self.assertEqual(updated["meta"]["raw_output_tail"], "stdout tail\nstderr tail")
        self.assertEqual(updated["meta"]["lineage_parent_stage"], "SELF_ITERATE_VERIFY")
        self.assertEqual(updated["meta"]["lineage_parent_receipt_path"], "/tmp/self_iterate_verify_stage_receipt.json")
        self.assertEqual(updated["meta"]["artifact_sources"]["report_path"]["source_kind"], "artifact_key")
        self.assertEqual(
            updated["meta"]["canonical_artifact_sources"]["failure_receipt_path"]["source_kind"],
            "failure_receipt",
        )
        self.assertEqual(updated["meta"]["contract_evidence"][0]["coverage_key"], "failure_receipt")
        self.assertEqual(reloaded["meta"]["failure_receipt_path"], str(receipt_path))

    def test_normalize_schedulable_contract_builds_blocking_skeleton_from_deferred_meta(self):
        normalized = self.module.normalize_schedulable_contract(
            {},
            {
                "stage": "SELF_ITERATE_REPORT",
                "confirmed_artifact_kind": "self_iterate_report",
                "decision": "deferred",
                "outcome": "blocked",
                "reason_code": "report_dependency_wait",
                "restart_stage": "SELF_ITERATE_REPORT",
                "wake_source": "retry_timer",
                "watchdog_repair_policy": "restart_stage_from_watchdog_failure_receipt",
            },
        )

        self.assertEqual(normalized["stage"], "SELF_ITERATE_REPORT")
        self.assertEqual(normalized["artifact_key"], "self_iterate_report")
        self.assertEqual(normalized["blocking_key"], "report_dependency_wait")
        self.assertEqual(normalized["restart_stage"], "SELF_ITERATE_REPORT")
        self.assertIn("dependency_name", normalized)
        self.assertEqual(normalized["dependency_name"], "")
        self.assertIn("next_eligible_at", normalized)
        self.assertEqual(normalized["next_eligible_at"], "")
        self.assertIn("retry_after_seconds", normalized)
        self.assertIsNone(normalized["retry_after_seconds"])
        self.assertEqual(normalized["wake_source"], "retry_timer")
        self.assertEqual(normalized["watchdog_repair_policy"], "restart_stage_from_watchdog_failure_receipt")

    def test_finish_event_meta_carries_shared_verdict_receipt(self):
        finish = self.module.finish_event_meta(
            {
                "shared_verdict_receipt": {
                    "schema_version": 1,
                    "receipt_kind": "shared_verdict_receipt",
                    "run_id": "run-1",
                    "repo": "owner/repo",
                    "stage": "HEALTHCHECK",
                    "window_started_at": "2026-03-17T06:10:00+00:00",
                    "window_ended_at": "2026-03-17T06:10:10+00:00",
                    "observation_window": {
                        "window_started_at": "2026-03-17T06:10:00+00:00",
                        "window_ended_at": "2026-03-17T06:10:10+00:00",
                    },
                    "observation_envelope_kind": "shared_observation_envelope",
                    "final_url": "http://127.0.0.1:1337/_health",
                    "redirect_chain": ["http://127.0.0.1:1337/_health"],
                    "status_family": "2xx",
                    "observed_state": "healthcheck_verdict_confirmed",
                    "verdict": "pass",
                    "conflict_reason": "mixed_evidence pass=2 fail=1",
                    "observation_producers": ["http_probe"],
                    "observation_summary": {
                        "verdict_counts": {"pass": 1},
                        "producer_counts": {"http_probe": 1},
                    },
                    "focus_observation": {
                        "source_name": "http_probe",
                        "probe_kind": "http",
                        "url_role": "healthcheck",
                    },
                    "next_stage": "AUDIT",
                    "stage_transition_target": "AUDIT",
                    "stage_transition_ready": True,
                    "shared_observation_envelope_path": "/tmp/health-shared-envelope.json",
                    "observations": [
                        {
                            "source_name": "http_probe",
                            "probe_kind": "http",
                            "url": "http://127.0.0.1:1337/_health",
                            "final_url": "http://127.0.0.1:1337/_health",
                            "redirect_chain": ["http://127.0.0.1:1337/_health"],
                            "window_started_at": "2026-03-17T06:10:00+00:00",
                            "window_ended_at": "2026-03-17T06:10:10+00:00",
                            "status_family": "2xx",
                            "observed_state": "healthcheck_http_healthy",
                            "verdict": "pass",
                        }
                    ],
                }
            }
        )

        self.assertEqual(finish["snapshot_kind"], "shared_verdict_receipt")
        self.assertEqual(finish["coverage_key"], "shared_verdict_receipt")
        self.assertEqual(finish["template_id"], "fallback.shared_verdict_receipt")
        self.assertEqual(finish["canonical_coverage_key"], "shared_verdict_receipt")
        self.assertEqual(finish["canonical_template_id"], "fallback.shared_verdict_receipt")
        self.assertEqual(finish["source_kind"], "shared_observation_envelope")
        self.assertEqual(finish["fallback_origin"], "shared_observation_envelope")
        self.assertEqual(finish["window_started_at"], "2026-03-17T06:10:00+00:00")
        self.assertEqual(finish["final_url"], "http://127.0.0.1:1337/_health")
        self.assertEqual(finish["status_family"], "2xx")
        self.assertEqual(finish["verdict"], "pass")
        self.assertEqual(finish["next_stage"], "AUDIT")
        self.assertEqual(finish["stage_transition_target"], "AUDIT")
        self.assertTrue(finish["stage_transition_ready"])
        self.assertEqual(finish["observation_producers"], ["http_probe"])
        self.assertEqual(finish["shared_observation_envelope_path"], "/tmp/health-shared-envelope.json")
        self.assertEqual(finish["observation_envelope_kind"], "shared_observation_envelope")
        self.assertEqual(finish["shared_observation_envelope"]["coverage_key"], "shared_observation_envelope")
        self.assertEqual(finish["shared_observation_envelope"]["shared_observation_envelope_path"], "/tmp/health-shared-envelope.json")
        self.assertEqual(finish["source_path"], "/tmp/health-shared-envelope.json")
        self.assertEqual(finish["observation_window"]["duration_ms"], 10000)
        self.assertEqual(finish["observation_summary"]["producer_counts"]["http_probe"], 1)
        self.assertEqual(finish["focus_observation"]["probe_kind"], "http")
        self.assertEqual(finish["shared_verdict_receipt"]["observations"][0]["observed_state"], "healthcheck_http_healthy")
        self.assertEqual(finish["contract_evidence"][0]["canonical_coverage_key"], "shared_verdict_receipt")
        self.assertEqual(finish["contract_evidence"][0]["source_path"], "/tmp/health-shared-envelope.json")

    def test_update_session_meta_synthesizes_cancel_receipt(self):
        session = self.module.create_session("vuln_pipeline_cancel", run_id="run-1", meta={"repo": "owner/repo"})

        updated = self.module.update_session_meta(
            session,
            {
                "cancel_receipt": {
                    "schema_version": 1,
                    "receipt_kind": "cancel_receipt",
                    "snapshot_kind": "cancel_receipt",
                    "run_id": "run-1",
                    "repo": "owner/repo",
                    "cancelled_at": "2026-03-18T08:00:00+00:00",
                    "trigger_source": "operator_cancel",
                    "cancel_trigger_source": "operator_cancel",
                    "previous_stage": "DEPLOY",
                    "previous_status": "running",
                    "final_stage": "CANCELLED",
                    "final_status": "cancelled",
                    "cancel_conclusion": "cancelled",
                    "canonical_conclusion_field": "cancel_conclusion",
                    "reason_code": "operator_cancelled",
                    "cancel_receipt_path": "/tmp/run-1/cancel_receipt.json",
                    "cancel_terminal_snapshot_path": "/tmp/run-1/cancel_terminal_snapshot.json",
                    "terminal_snapshot_path": "/tmp/run-1/cancel_terminal_snapshot.json",
                    "final_run_snapshot_path": "/tmp/run-1/cancel_terminal_snapshot.json",
                    "source_path": "/tmp/run-1/cancel_receipt.json",
                    "source_kind": "cancel_receipt",
                    "completion_token": "cancelled-token",
                    "previous_completion_token": "deploy-token",
                    "downstream_conclusion_field": "cancel_conclusion",
                    "final_run_snapshot": {
                        "run_id": "run-1",
                        "stage": "CANCELLED",
                        "status": "cancelled",
                    },
                    "stage_runtime_contract": {
                        "stage": "DEPLOY",
                        "attempt_id": "deploy-1",
                        "lease_id": "lease-cancel",
                        "heartbeat_at": "2026-03-18T08:00:00+00:00",
                        "progress_seq": 0,
                        "lease_status": "cancelled",
                        "completion_token": "cancelled-token",
                    },
                }
            },
        )

        reloaded = self.module.load_session_meta(session)
        self.assertEqual(updated["meta"]["snapshot_kind"], "cancel_receipt")
        self.assertEqual(updated["meta"]["coverage_key"], "cancel_receipt")
        self.assertEqual(updated["meta"]["template_id"], "fallback.cancel_receipt")
        self.assertEqual(updated["meta"]["cancel_conclusion"], "cancelled")
        self.assertEqual(updated["meta"]["terminal_conclusion_field"], "cancel_conclusion")
        self.assertEqual(updated["meta"]["downstream_conclusion_field"], "cancel_conclusion")
        self.assertEqual(updated["meta"]["trigger_source"], "operator_cancel")
        self.assertEqual(updated["meta"]["pre_cancel_stage"], "DEPLOY")
        self.assertEqual(updated["meta"]["terminal_stage"], "CANCELLED")
        self.assertEqual(updated["meta"]["completion_like_token"], "cancelled-token")
        self.assertEqual(updated["meta"]["terminal_completion_token"], "cancelled-token")
        self.assertEqual(updated["meta"]["cancel_terminal_snapshot_path"], "/tmp/run-1/cancel_terminal_snapshot.json")
        self.assertEqual(updated["meta"]["cancel_receipt"]["final_run_snapshot"]["stage"], "CANCELLED")
        self.assertEqual(updated["meta"]["stage_runtime_contract"]["lease_status"], "cancelled")
        self.assertEqual(reloaded["meta"]["cancel_receipt"]["cancel_receipt_path"], "/tmp/run-1/cancel_receipt.json")
        self.assertEqual(reloaded["meta"]["cancel_receipt"]["terminal_snapshot_path"], "/tmp/run-1/cancel_terminal_snapshot.json")
        self.assertEqual(reloaded["meta"]["cancel_receipt"]["final_run_snapshot"]["status"], "cancelled")
        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(parsed[-1]["message"], "session meta updated")
        self.assertEqual(parsed[-1]["context"]["meta"]["cancel_conclusion"], "cancelled")

    def test_finish_event_meta_carries_cancel_receipt(self):
        finish = self.module.finish_event_meta(
            {
                "cancel_receipt": {
                    "schema_version": 1,
                    "receipt_kind": "cancel_receipt",
                    "snapshot_kind": "cancel_receipt",
                    "run_id": "run-1",
                    "repo": "owner/repo",
                    "cancelled_at": "2026-03-18T08:10:00+00:00",
                    "trigger_source": "watchdog_cancel",
                    "cancel_trigger_source": "watchdog_cancel",
                    "previous_stage": "SELF_ITERATE_ANALYZE",
                    "previous_status": "running",
                    "final_stage": "CANCELLED",
                    "final_status": "cancelled",
                    "cancel_conclusion": "cancelled",
                    "canonical_conclusion_field": "cancel_conclusion",
                    "reason_code": "operator_cancelled",
                    "cancel_receipt_path": "/tmp/run-1/cancel_receipt.json",
                    "cancel_terminal_snapshot_path": "/tmp/run-1/cancel_terminal_snapshot.json",
                    "terminal_snapshot_path": "/tmp/run-1/cancel_terminal_snapshot.json",
                    "final_run_snapshot_path": "/tmp/run-1/cancel_terminal_snapshot.json",
                    "source_path": "/tmp/run-1/cancel_receipt.json",
                    "source_kind": "cancel_receipt",
                    "completion_token": "cancelled-token",
                    "previous_completion_token": "analyze-token",
                    "downstream_conclusion_field": "cancel_conclusion",
                    "final_run_snapshot": {
                        "run_id": "run-1",
                        "stage": "CANCELLED",
                        "status": "cancelled",
                    },
                    "stage_runtime_contract": {
                        "stage": "SELF_ITERATE_ANALYZE",
                        "attempt_id": "self_iterate_analyze-1",
                        "lease_id": "lease-cancel",
                        "heartbeat_at": "2026-03-18T08:10:00+00:00",
                        "progress_seq": 0,
                        "lease_status": "cancelled",
                        "completion_token": "cancelled-token",
                    },
                    "previous_stage_runtime_contract": {
                        "stage": "SELF_ITERATE_ANALYZE",
                        "attempt_id": "self_iterate_analyze-1",
                        "lease_id": "lease-analyze",
                        "heartbeat_at": "2026-03-18T08:09:58+00:00",
                        "progress_seq": 14,
                        "lease_status": "active",
                        "completion_token": "analyze-token",
                    },
                }
            }
        )

        self.assertEqual(finish["snapshot_kind"], "cancel_receipt")
        self.assertEqual(finish["coverage_key"], "cancel_receipt")
        self.assertEqual(finish["template_id"], "fallback.cancel_receipt")
        self.assertEqual(finish["cancel_conclusion"], "cancelled")
        self.assertEqual(finish["canonical_conclusion_field"], "cancel_conclusion")
        self.assertEqual(finish["downstream_conclusion_field"], "cancel_conclusion")
        self.assertEqual(finish["trigger_source"], "watchdog_cancel")
        self.assertEqual(finish["cancel_trigger_source"], "watchdog_cancel")
        self.assertEqual(finish["previous_stage"], "SELF_ITERATE_ANALYZE")
        self.assertEqual(finish["terminal_stage"], "CANCELLED")
        self.assertEqual(finish["completion_token"], "cancelled-token")
        self.assertEqual(finish["completion_like_token"], "cancelled-token")
        self.assertEqual(finish["terminal_completion_token"], "cancelled-token")
        self.assertEqual(finish["cancel_receipt_path"], "/tmp/run-1/cancel_receipt.json")
        self.assertEqual(finish["cancel_terminal_snapshot_path"], "/tmp/run-1/cancel_terminal_snapshot.json")
        self.assertEqual(finish["source_kind"], "cancel_receipt")
        self.assertEqual(finish["final_run_snapshot"]["status"], "cancelled")
        self.assertEqual(finish["terminal_run_snapshot"]["stage"], "CANCELLED")
        self.assertEqual(finish["stage_runtime_contract"]["lease_status"], "cancelled")
        self.assertEqual(finish["previous_stage_runtime_contract"]["completion_token"], "analyze-token")
        self.assertEqual(finish["contract_evidence"][0]["canonical_coverage_key"], "cancel_receipt")
        self.assertEqual(finish["contract_evidence"][0]["source_path"], "/tmp/run-1/cancel_receipt.json")

    def test_normalize_cancel_receipt_accepts_terminal_snapshot_only_source(self):
        normalized = self.module.normalize_cancel_receipt(
            None,
            {
                "cancel_terminal_snapshot": {
                    "schema_version": 1,
                    "receipt_kind": "cancel_terminal_snapshot",
                    "snapshot_kind": "cancel_terminal_snapshot",
                    "run_id": "run-1",
                    "repo": "owner/repo",
                    "cancelled_at": "2026-03-18T08:10:00+00:00",
                    "trigger_source": "watchdog_cancel",
                    "cancel_trigger_source": "watchdog_cancel",
                    "previous_stage": "SELF_ITERATE_ANALYZE",
                    "previous_status": "running",
                    "final_stage": "CANCELLED",
                    "final_status": "cancelled",
                    "cancel_conclusion": "cancelled",
                    "canonical_conclusion_field": "cancel_conclusion",
                    "downstream_conclusion_field": "cancel_conclusion",
                    "cancel_receipt_path": "/tmp/run-1/cancel_receipt.json",
                    "cancel_terminal_snapshot_path": "/tmp/run-1/cancel_terminal_snapshot.json",
                    "terminal_snapshot_path": "/tmp/run-1/cancel_terminal_snapshot.json",
                    "final_run_snapshot_path": "/tmp/run-1/cancel_terminal_snapshot.json",
                    "source_path": "/tmp/run-1/cancel_terminal_snapshot.json",
                    "source_kind": "cancel_terminal_snapshot",
                    "completion_token": "cancelled-token",
                    "completion_like_token": "cancelled-token",
                    "previous_completion_token": "analyze-token",
                    "final_run_snapshot": {
                        "run_id": "run-1",
                        "stage": "CANCELLED",
                        "status": "cancelled",
                    },
                    "stage_runtime_contract": {
                        "stage": "SELF_ITERATE_ANALYZE",
                        "attempt_id": "self_iterate_analyze-1",
                        "lease_id": "lease-cancel",
                        "heartbeat_at": "2026-03-18T08:10:00+00:00",
                        "progress_seq": 0,
                        "lease_status": "cancelled",
                        "completion_token": "cancelled-token",
                    },
                }
            },
        )

        self.assertEqual(normalized["coverage_key"], "cancel_receipt")
        self.assertEqual(normalized["source_kind"], "cancel_terminal_snapshot")
        self.assertIn("cancel_receipt", normalized["coverage_families"])
        self.assertIn("cancel_terminal_snapshot", normalized["coverage_families"])
        self.assertIn("fallback.cancel_terminal_snapshot", normalized["template_families"])
        self.assertIn("cancel_terminal_snapshot", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.cancel_terminal_snapshot", normalized["resolution_template_ids"])
        self.assertEqual(normalized["cancel_receipt_path"], "/tmp/run-1/cancel_receipt.json")
        self.assertEqual(normalized["cancel_terminal_snapshot_path"], "/tmp/run-1/cancel_terminal_snapshot.json")
        self.assertEqual(normalized["terminal_snapshot_path"], "/tmp/run-1/cancel_terminal_snapshot.json")
        self.assertEqual(normalized["final_run_snapshot_path"], "/tmp/run-1/cancel_terminal_snapshot.json")
        self.assertEqual(normalized["downstream_conclusion_field"], "cancel_conclusion")
        self.assertEqual(normalized["completion_like_token"], "cancelled-token")
        self.assertEqual(normalized["final_run_snapshot"]["status"], "cancelled")
        self.assertEqual(normalized["stage_runtime_contract"]["lease_status"], "cancelled")

    def test_normalize_shared_verdict_receipt_accepts_envelope_only_source(self):
        normalized = self.module.normalize_shared_verdict_receipt(
            None,
            {
                "shared_observation_envelope": {
                    "schema_version": 1,
                    "envelope_kind": "shared_observation_envelope",
                    "run_id": "run-1",
                    "repo": "owner/repo",
                    "stage": "DEPLOY",
                    "window_started_at": "2026-03-17T06:20:00+00:00",
                    "window_ended_at": "2026-03-17T06:20:03+00:00",
                    "final_url": "http://127.0.0.1:9080/admin",
                    "redirect_chain": ["http://127.0.0.1:9080/admin"],
                    "status_family": "2xx",
                    "observed_state": "deploy_verdict_confirmed",
                    "verdict": "pass",
                    "shared_observation_envelope_path": "/tmp/deploy-shared-envelope.json",
                    "shared_verdict_receipt_path": "/tmp/deploy-shared-receipt.json",
                    "next_stage": "HEALTHCHECK",
                    "stage_transition_target": "HEALTHCHECK",
                    "stage_transition_ready": True,
                    "observations": [
                        {
                            "source_name": "http_probe",
                            "probe_kind": "http",
                            "url": "http://127.0.0.1:9080/admin",
                            "final_url": "http://127.0.0.1:9080/admin",
                            "redirect_chain": ["http://127.0.0.1:9080/admin"],
                            "window_started_at": "2026-03-17T06:20:00+00:00",
                            "window_ended_at": "2026-03-17T06:20:03+00:00",
                            "status_family": "2xx",
                            "observed_state": "service_http_ok",
                            "verdict": "pass",
                        }
                    ],
                }
            },
        )

        self.assertEqual(normalized["coverage_key"], "shared_verdict_receipt")
        self.assertEqual(normalized["canonical_coverage_key"], "shared_verdict_receipt")
        self.assertEqual(normalized["canonical_template_id"], "fallback.shared_verdict_receipt")
        self.assertEqual(normalized["shared_observation_envelope_path"], "/tmp/deploy-shared-envelope.json")
        self.assertEqual(normalized["shared_verdict_receipt_path"], "/tmp/deploy-shared-receipt.json")
        self.assertEqual(normalized["next_stage"], "HEALTHCHECK")
        self.assertEqual(normalized["source_path"], "/tmp/deploy-shared-receipt.json")
        self.assertEqual(normalized["source_kind"], "shared_verdict_receipt")
        self.assertEqual(normalized["shared_observation_envelope"]["coverage_key"], "shared_observation_envelope")
        self.assertEqual(normalized["failure_origin"], "none")
        self.assertEqual(normalized["blocking"]["level"], "none")
        self.assertEqual(normalized["confidence_weight"], 0.84)

    def test_normalize_stage_receipt_backfills_receipt_handoff_contract_for_legacy_receipt(self):
        normalized = self.module.normalize_stage_receipt(
            {
                "schema_version": 1,
                "receipt_kind": "stage_receipt",
                "run_id": "run-1",
                "repo": "owner/repo",
                "stage": "SEND_MAIL",
                "next_stage": "SELF_ITERATE_COLLECT",
                "stage_transition_target": "SELF_ITERATE_COLLECT",
                "stage_transition_ready": True,
                "stage_receipt_path": "/tmp/send_mail_stage_receipt.json",
                "source_path": "/tmp/send_mail_stage_receipt.json",
                "source_kind": "stage_receipt",
                "confirmed_artifact_name": "mail_send_receipt",
                "confirmed_artifact_path": "/tmp/mail_send_receipt.json",
                "confirmed_artifact_kind": "mail_send_receipt",
                "input_watermark": "mail-batch-2",
            }
        )

        contract = normalized["receipt_handoff_contract"]
        self.assertEqual(contract["receipt_path"], "/tmp/send_mail_stage_receipt.json")
        self.assertEqual(contract["stage"], "SEND_MAIL")
        self.assertEqual(contract["next_stage"], "SELF_ITERATE_COLLECT")
        self.assertEqual(contract["artifact_key"], "mail_send_receipt")
        self.assertEqual(contract["input_watermark"], "mail-batch-2")
        self.assertEqual(contract["baseline_receipt_path"], "/tmp/send_mail_stage_receipt.json")
        self.assertEqual(contract["baseline_stage"], "SEND_MAIL")
        self.assertEqual(contract["baseline_reuse_strategy"], "reuse_baseline_receipt")
        self.assertTrue(contract["receipt_id"])
        self.assertTrue(contract["evidence_hash"])

    def test_normalize_shared_verdict_receipt_prefers_explicit_blocking_fields_when_present(self):
        normalized = self.module.normalize_shared_verdict_receipt(
            {
                "schema_version": 1,
                "receipt_kind": "shared_verdict_receipt",
                "run_id": "run-1",
                "repo": "owner/repo",
                "stage": "DEPLOY",
                "window_started_at": "2026-03-17T06:20:00+00:00",
                "window_ended_at": "2026-03-17T06:20:03+00:00",
                "final_url": "http://127.0.0.1:9080/admin",
                "redirect_chain": ["http://127.0.0.1:9080/admin"],
                "status_family": "2xx",
                "observed_state": "deploy_verdict_confirmed",
                "verdict": "pass",
                "failure_origin": "tool_constraint",
                "blocking": {
                    "level": "hard",
                    "is_blocking": True,
                    "failure_origin": "tool_constraint",
                    "reason_code": "codex_unavailable",
                },
                "confidence_weight": 0.22,
                "observations": [
                    {
                        "source_name": "http_probe",
                        "probe_kind": "http",
                        "url": "http://127.0.0.1:9080/admin",
                        "final_url": "http://127.0.0.1:9080/admin",
                        "redirect_chain": ["http://127.0.0.1:9080/admin"],
                        "window_started_at": "2026-03-17T06:20:00+00:00",
                        "window_ended_at": "2026-03-17T06:20:03+00:00",
                        "status_family": "2xx",
                        "observed_state": "service_http_ok",
                        "verdict": "pass",
                    }
                ],
            }
        )

        self.assertEqual(normalized["failure_origin"], "tool_constraint")
        self.assertEqual(normalized["blocking"]["level"], "hard")
        self.assertTrue(normalized["blocking"]["is_blocking"])
        self.assertEqual(normalized["blocking"]["reason_code"], "codex_unavailable")
        self.assertEqual(normalized["confidence_weight"], 0.22)

    def test_legacy_resolution_fingerprints_for_alias_supports_shared_verdict_receipt(self):
        coverage_key, template_id = self.module.legacy_resolution_aliases_for_fingerprint("216ecbf243b71524")

        self.assertEqual(coverage_key, "shared_verdict_receipt")
        self.assertEqual(template_id, "fallback.shared_verdict_receipt")
        matched = self.module.legacy_resolution_fingerprints_for_alias(
            "shared_verdict_receipt",
            "fallback.shared_verdict_receipt",
        )
        self.assertIn("216ecbf243b71524", matched)
        self.assertIn("574af1a0c7713078", matched)

    def test_legacy_resolution_fingerprints_for_alias_supports_cancel_terminal_snapshot(self):
        coverage_key, template_id = self.module.legacy_resolution_aliases_for_fingerprint(
            self.module.CANCEL_RECEIPT_BRIDGE_FINGERPRINTS[0]
        )

        self.assertEqual(coverage_key, "cancel_receipt")
        self.assertEqual(template_id, "fallback.cancel_receipt")
        matched = self.module.legacy_resolution_fingerprints_for_alias(
            "cancel_terminal_snapshot",
            "fallback.cancel_terminal_snapshot",
        )
        self.assertEqual(matched, list(self.module.CANCEL_RECEIPT_BRIDGE_FINGERPRINTS))

    def test_normalize_suggestion_record_coverage_recognizes_shared_verdict_text_hint_bundle(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "headline": "新增共享的同窗多证据裁决层",
                "suggestion": "在阶段切换前增加统一的 shared verdict 收口层，要求 HTTP、浏览器、healthcheck、管理页等观测先归一到同一 observation envelope，再输出单一结构化 verdict receipt，至少固定 window_started_at/window_ended_at、redirect_chain、final_url、status_family、observed_state、verdict、conflict_reason 等字段。",
                "evidence": [
                    {
                        "message": "shared_verdict_receipt now carries stage_transition_target and observation_producers",
                        "context": "shared observation envelope redirect_chain final_url status_family observed_state conflict_reason",
                    }
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "shared_verdict_receipt")
        self.assertEqual(normalized["template_id"], "fallback.shared_verdict_receipt")
        self.assertIn("shared_verdict_receipt", normalized["coverage_families"])
        self.assertIn("shared_observation_envelope", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.shared_observation_envelope", normalized["resolution_template_ids"])

    def test_update_session_meta_synthesizes_self_iterate_execute_noop_contract_from_top_level_aliases(self):
        session = self.module.create_session("self_iterate_execute", run_id="run-1", meta={"repo": "owner/repo"})

        updated = self.module.update_session_meta(
            session,
            {
                "snapshot_kind": "self_iterate_execute",
                "plan_path": "/tmp/plan.json",
                "execute_path": "/tmp/execute.json",
                "decision": "noop",
                "reason_code": "all_actions_deferred",
                "noop_reason_code": "all_actions_deferred",
                "deferred_count": 2,
                "apply_now_count": 0,
                "applied_updates": 0,
                "reconciled_updates": 0,
                "code_change_count": 0,
            },
        )

        reloaded = self.module.load_session_meta(session)
        self.assertEqual(updated["meta"]["decision"], "noop")
        self.assertEqual(updated["meta"]["reason_code"], "all_actions_deferred")
        self.assertEqual(updated["meta"]["coverage_key"], "structured_decision_receipt")
        self.assertEqual(updated["meta"]["template_id"], "fallback.structured_decision_receipt")
        self.assertEqual(updated["meta"]["self_iterate_execute_decision_contract"]["reason_code"], "all_actions_deferred")
        self.assertEqual(
            updated["meta"]["self_iterate_execute_decision_contract"]["source_cursor"],
            "/tmp/plan.json",
        )
        self.assertEqual(
            updated["meta"]["self_iterate_execute_decision_contract"]["handled_cursor"],
            "/tmp/execute.json",
        )
        self.assertEqual(reloaded["meta"]["decision"], "noop")
        self.assertEqual(reloaded["meta"]["reason_code"], "all_actions_deferred")
        self.assertEqual(reloaded["meta"]["deferred_count"], 2)
        self.assertEqual(
            reloaded["meta"]["self_iterate_execute_decision_contract"]["reason_code"],
            "all_actions_deferred",
        )
        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(parsed[-1]["message"], "session meta updated")
        self.assertEqual(parsed[-1]["context"]["meta"]["reason_code"], "all_actions_deferred")

    def test_update_session_meta_backfills_self_iterate_execute_paths_from_contract_only_meta(self):
        session = self.module.create_session("self_iterate_execute", run_id="run-1", meta={"repo": "owner/repo"})

        updated = self.module.update_session_meta(
            session,
            {
                "self_iterate_execute_decision_contract": {
                    "contract_version": 1,
                    "decision": "noop",
                    "reason_code": "all_actions_deferred",
                    "decision_reason": "all_actions_deferred",
                    "noop_reason_code": "all_actions_deferred",
                    "trigger_source": "self_iterate",
                    "handoff_token": "run-1:SELF_ITERATE_VERIFY",
                    "resume_token": "run-1:SELF_ITERATE_VERIFY",
                    "source_cursor": "/tmp/plan.json",
                    "handled_cursor": "/tmp/execute.json",
                    "next_poll_hint": "SELF_ITERATE_VERIFY",
                    "blocking_key": "all_actions_deferred",
                    "next_expected_trigger": "SELF_ITERATE_VERIFY",
                    "decision_basis": {
                        "deferred_count": 1,
                        "reason_code": "all_actions_deferred",
                    },
                }
            },
        )

        self.assertEqual(updated["meta"]["snapshot_kind"], "self_iterate_execute")
        self.assertEqual(updated["meta"]["plan_path"], "/tmp/plan.json")
        self.assertEqual(updated["meta"]["execute_path"], "/tmp/execute.json")
        self.assertEqual(
            updated["meta"]["self_iterate_execute_decision_contract"]["reason_code"],
            "all_actions_deferred",
        )

    def test_update_session_meta_synthesizes_collect_summary_from_top_level_aliases(self):
        session = self.module.create_session("self_iterate_collect", run_id="run-1", meta={"repo": "owner/repo"})

        updated = self.module.update_session_meta(
            session,
            {
                "snapshot_kind": "self_iterate_collect",
                "board_path": "/tmp/board.json",
                "payload_path": "/tmp/payload.json",
                "board_generated_at": "2026-03-17T06:00:00+00:00",
                "board_watermark": "2026-03-17T06:00:00+00:00",
                "previous_board_watermark": "2026-03-16T06:00:00+00:00",
                "open_group_count": 3,
                "covered_group_count": 1,
                "actionable_group_count": 2,
                "low_signal_group_count": 1,
            },
        )

        collect_summary = updated["meta"]["collect_summary"]
        self.assertEqual(collect_summary["board_path"], "/tmp/board.json")
        self.assertEqual(collect_summary["payload_path"], "/tmp/payload.json")
        self.assertEqual(collect_summary["generated_at"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(collect_summary["board_generated_at"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(collect_summary["review_input_source"], "self_iterate_collect")
        self.assertEqual(collect_summary["summary_kind"], "self_iterate_collect_incremental_summary")
        self.assertEqual(collect_summary["summary_version"], 1)
        self.assertEqual(collect_summary["previous_generated_at"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(collect_summary["previous_board_generated_at"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(collect_summary["board_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(collect_summary["previous_board_watermark"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(collect_summary["counts"]["open"], 3)
        self.assertEqual(collect_summary["counts"]["covered"], 1)
        self.assertEqual(updated["meta"]["previous_board_watermark"], "2026-03-16T06:00:00+00:00")

    def test_update_session_meta_synthesizes_self_iterate_start_contract_from_top_level_aliases(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_start",
            run_id="_self_iterate",
            meta={"repo": "_self_iterate"},
        )

        updated = self.module.update_session_meta(
            session,
            {
                "snapshot_kind": "self_iterate_start",
                "run_id": "run-self-iterate-meta-1",
                "repo": "_self_iterate",
                "created_run_id": "run-self-iterate-meta-1",
                "source_repo": "_self_iterate",
                "start_stage": "SELF_ITERATE_COLLECT",
                "initial_stage": "SELF_ITERATE_COLLECT",
                "expected_next_stage": "SELF_ITERATE_COLLECT",
                "entrypoint_mode": "standalone",
                "trigger_reason": "self_iterate_start",
                "decision": "handoff",
                "reason_code": "self_iterate_start_created",
                "trigger_source": "self_iterate_start",
                "handoff_token": "run-self-iterate-meta-1",
                "resume_token": "run-self-iterate-meta-1",
                "idempotency_key": "_self_iterate",
                "compatibility_mode": "additive_backward_compatible",
                "lineage_mode": "bridge",
                "lineage_bridge_coverage_key": "self_iterate_start_lineage_bridge",
                "lineage_bridge_template_id": "fallback.self_iterate_start_lineage_bridge",
            },
        )

        reloaded = self.module.load_session_meta(session)
        self.assertEqual(updated["meta"]["created_run_id"], "run-self-iterate-meta-1")
        self.assertEqual(updated["meta"]["decision"], "handoff")
        self.assertEqual(updated["meta"]["reason_code"], "self_iterate_start_created")
        self.assertEqual(updated["meta"]["trigger_source"], "self_iterate_start")
        self.assertEqual(updated["meta"]["handoff_token"], "run-self-iterate-meta-1")
        self.assertEqual(updated["meta"]["source_lineage_bridge_coverage_key"], "self_iterate_start_lineage_bridge")
        self.assertEqual(
            updated["meta"]["source_lineage_bridge_template_id"],
            "fallback.self_iterate_start_lineage_bridge",
        )
        self.assertEqual(updated["meta"]["coverage_key"], "self_iterate_start_contract")
        self.assertEqual(updated["meta"]["template_id"], "fallback.self_iterate_start_contract")
        self.assertEqual(
            updated["meta"]["self_iterate_start_contract"]["created_run_id"],
            "run-self-iterate-meta-1",
        )
        self.assertEqual(
            updated["meta"]["self_iterate_start_contract"]["decision"],
            "handoff",
        )
        self.assertEqual(
            updated["meta"]["self_iterate_start_contract"]["self_iterate_start_lineage_bridge"]["coverage_key"],
            "self_iterate_start_lineage_bridge",
        )
        self.assertEqual(
            updated["meta"]["self_iterate_start_lineage_bridge"]["coverage_key"],
            "self_iterate_start_lineage_bridge",
        )
        self.assertEqual(
            updated["meta"]["self_iterate_start_lineage_bridge"]["bridge_kind"],
            "deterministic_reconcile_lineage_bridge",
        )
        self.assertEqual(
            updated["meta"]["resolution_coverage_aliases"],
            ["self_iterate_start_contract", "self_iterate_start_lineage_bridge"],
        )
        self.assertEqual(
            updated["meta"]["resolution_template_aliases"],
            ["fallback.self_iterate_start_contract", "fallback.self_iterate_start_lineage_bridge"],
        )
        self.assertEqual(
            reloaded["meta"]["self_iterate_start_contract"]["created_run_id"],
            "run-self-iterate-meta-1",
        )
        self.assertEqual(
            reloaded["meta"]["self_iterate_start_contract"]["self_iterate_start_lineage_bridge"]["template_id"],
            "fallback.self_iterate_start_lineage_bridge",
        )
        self.assertEqual(
            reloaded["meta"]["self_iterate_start_lineage_bridge"]["coverage_key"],
            "self_iterate_start_lineage_bridge",
        )
        self.assertEqual(reloaded["meta"]["source_lineage_bridge_coverage_key"], "self_iterate_start_lineage_bridge")
        self.assertEqual(
            reloaded["meta"]["source_lineage_bridge_template_id"],
            "fallback.self_iterate_start_lineage_bridge",
        )
        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(parsed[-1]["message"], "session meta updated")
        self.assertEqual(parsed[-1]["context"]["meta"]["decision"], "handoff")

    def test_update_session_meta_synthesizes_self_iterate_start_contract_from_generic_bridge_alias(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_start",
            run_id="_self_iterate",
            meta={"repo": "_self_iterate"},
        )

        updated = self.module.update_session_meta(
            session,
            {
                "snapshot_kind": "self_iterate_start",
                "bridge": {
                    "coverage_key": "self_iterate_start_lineage_bridge",
                    "template_id": "fallback.self_iterate_start_lineage_bridge",
                    "bridge_kind": "deterministic_reconcile_lineage_bridge",
                    "canonical_coverage_key": "self_iterate_start_contract",
                    "canonical_template_id": "fallback.self_iterate_start_contract",
                    "created_run_id": "run-self-iterate-bridge-only",
                    "source_repo": "_self_iterate",
                    "start_stage": "SELF_ITERATE_COLLECT",
                    "entrypoint_mode": "standalone",
                    "trigger_reason": "self_iterate_start",
                    "expected_next_stage": "SELF_ITERATE_COLLECT",
                    "decision": "handoff",
                    "reason_code": "self_iterate_start_created",
                    "trigger_source": "self_iterate_start",
                    "handoff_token": "run-self-iterate-bridge-only",
                    "resume_token": "run-self-iterate-bridge-only",
                    "compatibility_mode": "additive_backward_compatible",
                    "idempotency_key": "_self_iterate",
                    "source_cursor": "_self_iterate",
                    "handled_cursor": "run-self-iterate-bridge-only",
                    "next_poll_hint": "SELF_ITERATE_COLLECT",
                    "blocking_key": "_self_iterate",
                    "lineage_mode": "bridge",
                    "resolution_coverage_aliases": [
                        "self_iterate_start_contract",
                        "self_iterate_start_lineage_bridge",
                    ],
                    "resolution_template_aliases": [
                        "fallback.self_iterate_start_contract",
                        "fallback.self_iterate_start_lineage_bridge",
                    ],
                },
            },
        )

        self.assertEqual(updated["meta"]["coverage_key"], "self_iterate_start_contract")
        self.assertEqual(updated["meta"]["template_id"], "fallback.self_iterate_start_contract")
        self.assertEqual(updated["meta"]["bridge_kind"], "deterministic_reconcile_lineage_bridge")
        self.assertEqual(updated["meta"]["canonical_coverage_key"], "self_iterate_start_contract")
        self.assertEqual(updated["meta"]["canonical_template_id"], "fallback.self_iterate_start_contract")
        self.assertEqual(updated["meta"]["entrypoint_mode"], "standalone")
        self.assertEqual(updated["meta"]["trigger_reason"], "self_iterate_start")
        self.assertEqual(updated["meta"]["expected_next_stage"], "SELF_ITERATE_COLLECT")
        self.assertEqual(updated["meta"]["compatibility_mode"], "additive_backward_compatible")
        self.assertEqual(updated["meta"]["idempotency_key"], "_self_iterate")
        self.assertEqual(updated["meta"]["source_cursor"], "_self_iterate")
        self.assertEqual(updated["meta"]["handled_cursor"], "run-self-iterate-bridge-only")
        self.assertEqual(updated["meta"]["next_poll_hint"], "SELF_ITERATE_COLLECT")
        self.assertEqual(updated["meta"]["blocking_key"], "_self_iterate")
        self.assertEqual(updated["meta"]["lineage_mode"], "bridge")
        self.assertEqual(updated["meta"]["source_lineage_bridge_coverage_key"], "self_iterate_start_lineage_bridge")
        self.assertEqual(
            updated["meta"]["source_lineage_bridge_template_id"],
            "fallback.self_iterate_start_lineage_bridge",
        )
        self.assertEqual(
            updated["meta"]["self_iterate_start_contract"]["bridge_kind"],
            "deterministic_reconcile_lineage_bridge",
        )
        self.assertEqual(
            updated["meta"]["self_iterate_start_contract"]["canonical_coverage_key"],
            "self_iterate_start_contract",
        )
        self.assertEqual(
            updated["meta"]["self_iterate_start_contract"]["canonical_template_id"],
            "fallback.self_iterate_start_contract",
        )
        self.assertEqual(
            updated["meta"]["self_iterate_start_contract"]["compatibility_mode"],
            "additive_backward_compatible",
        )
        self.assertEqual(
            updated["meta"]["lineage"]["bridge"]["coverage_key"],
            "self_iterate_start_lineage_bridge",
        )

    def test_update_session_meta_deep_merges_collect_summary_counts(self):
        session = self.module.create_session("self_iterate_collect", run_id="run-1", meta={"repo": "owner/repo"})
        self.module.update_session_meta(
            session,
            {
                "collect_summary": {
                    "board_path": "/tmp/board.json",
                    "payload_path": "/tmp/payload.json",
                    "board_generated_at": "2026-03-17T06:00:00+00:00",
                    "input_watermark": "2026-03-17T06:00:00+00:00",
                    "open_group_count": 3,
                    "covered_group_count": 1,
                    "actionable_group_count": 2,
                    "low_signal_group_count": 1,
                    "counts": {
                        "open": 3,
                        "covered": 1,
                        "actionable": 2,
                        "low_signal": 1,
                    },
                }
            },
        )

        updated = self.module.update_session_meta(
            session,
            {
                "collect_summary": {
                    "previous_board_path": "/tmp/board-prev.json",
                    "counts": {
                        "covered": 2,
                    },
                }
            },
        )

        collect_summary = updated["meta"]["collect_summary"]
        self.assertEqual(collect_summary["counts"]["open"], 3)
        self.assertEqual(collect_summary["counts"]["covered"], 2)
        self.assertEqual(collect_summary["counts"]["actionable"], 2)
        self.assertEqual(collect_summary["counts"]["low_signal"], 1)
        self.assertEqual(collect_summary["previous_board_path"], "/tmp/board-prev.json")

    def test_finalize_session_carries_collect_summary_into_finish_event(self):
        session = self.module.create_session("self_iterate_collect", run_id="run-1", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "collect done",
                extra_meta={
                    "snapshot_kind": "self_iterate_collect",
                    "collect_summary": {
                        "board_path": "/tmp/board.json",
                        "payload_path": "/tmp/payload.json",
                        "board_generated_at": "2026-03-17T06:00:00+00:00",
                        "board_snapshot_source": "persisted_board_snapshot",
                        "board_watermark": "2026-03-17T06:00:00+00:00",
                        "input_watermark": "2026-03-17T06:00:00+00:00",
                        "review_input_source": "self_iterate_collect",
                        "watermark_source": "board_generated_at",
                        "board_stats": {
                            "group_count": 4,
                            "open_group_count": 3,
                            "covered_group_count": 1,
                            "actionable_group_count": 2,
                            "low_signal_group_count": 1,
                        },
                        "group_count": 4,
                        "open_group_count": 3,
                        "covered_group_count": 1,
                        "actionable_group_count": 2,
                        "low_signal_group_count": 1,
                        "counts": {
                            "total": 4,
                            "open": 3,
                            "covered": 1,
                            "actionable": 2,
                            "low_signal": 1,
                        },
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["collect_summary"]["payload_path"], "/tmp/payload.json")
        self.assertEqual(finished["collect_summary"]["board_snapshot_source"], "persisted_board_snapshot")
        self.assertEqual(finished["collect_summary"]["input_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["watermark_source"], "board_generated_at")
        self.assertEqual(finished["collect_summary"]["open_group_count"], 3)
        self.assertEqual(finished["collect_summary"]["counts"]["open"], 3)
        self.assertEqual(finished["collect_summary"]["board_stats"]["open_group_count"], 3)
        self.assertEqual(finished["collect_summary"]["input_baseline"]["current"]["board_path"], "/tmp/board.json")
        self.assertEqual(finished["collect_summary"]["input_baseline"]["current"]["payload_path"], "/tmp/payload.json")
        self.assertEqual(
            finished["collect_summary"]["input_baseline"]["current"]["board_generated_at"],
            "2026-03-17T06:00:00+00:00",
        )
        self.assertEqual(finished["collect_summary"]["input_baseline"]["current"]["counts"]["actionable"], 2)
        self.assertEqual(finished["board_path"], "/tmp/board.json")
        self.assertEqual(finished["board_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["watermark_source"], "board_generated_at")
        self.assertEqual(finished["board_stats"]["open_group_count"], 3)
        self.assertEqual(finished["input_baseline"]["current"]["board_stats"]["covered_group_count"], 1)
        self.assertEqual(finished["input_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["counts"]["covered"], 1)

    def test_finalize_session_prefers_collect_summary_input_watermark(self):
        session = self.module.create_session("self_iterate_collect", run_id="run-1", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "collect done",
                extra_meta={
                    "snapshot_kind": "self_iterate_collect",
                    "collect_summary": {
                        "board_path": "/tmp/board.json",
                        "payload_path": "/tmp/payload.json",
                        "board_generated_at": "2026-03-17T06:00:00+00:00",
                        "board_watermark": "board-watermark",
                        "input_watermark": "input-watermark",
                        "review_input_source": "self_iterate_collect",
                        "open_group_count": 3,
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["collect_summary"]["input_watermark"], "input-watermark")
        self.assertEqual(finished["input_watermark"], "input-watermark")

    def test_finalize_session_collect_summary_accepts_generated_at_and_board_stats_aliases(self):
        session = self.module.create_session("self_iterate_collect", run_id="run-1", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "collect done",
                extra_meta={
                    "snapshot_kind": "self_iterate_collect",
                    "generated_at": "2026-03-17T06:00:00+00:00",
                    "board_stats": {
                        "group_count": 4,
                        "open_group_count": 3,
                        "covered_group_count": 1,
                        "actionable_group_count": 2,
                        "low_signal_group_count": 1,
                    },
                    "collect_summary": {
                        "board_path": "/tmp/board.json",
                        "payload_path": "/tmp/payload.json",
                        "review_input_source": "self_iterate_collect",
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["collect_summary"]["board_generated_at"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["board_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["input_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["counts"]["open"], 3)
        self.assertEqual(finished["collect_summary"]["counts"]["covered"], 1)
        self.assertEqual(finished["collect_summary"]["counts"]["actionable"], 2)
        self.assertEqual(finished["collect_summary"]["counts"]["low_signal"], 1)
        self.assertEqual(finished["collect_summary"]["board_stats"]["open_group_count"], 3)
        self.assertEqual(finished["board_stats"]["open_group_count"], 3)
        self.assertEqual(finished["group_count"], 4)

    def test_normalize_finish_collect_summary_derives_generated_at_from_board_snapshot_mtime(self):
        board_path = self.tmp / "board.json"
        board_path.write_text("{}", encoding="utf-8")
        board_mtime = dt.datetime(2026, 3, 17, 6, 30, tzinfo=dt.timezone.utc)
        os.utime(board_path, (board_mtime.timestamp(), board_mtime.timestamp()))
        payload_path = self.tmp / "payload.json"

        summary = self.module.normalize_finish_collect_summary(
            {
                "collect_summary": {
                    "board_path": str(board_path),
                    "payload_path": str(payload_path),
                    "review_input_source": "self_iterate_collect",
                    "board_stats": {
                        "group_count": 4,
                        "open_group_count": 3,
                        "covered_group_count": 1,
                        "actionable_group_count": 2,
                        "low_signal_group_count": 1,
                    },
                }
            }
        )

        self.assertEqual(summary["board_generated_at"], board_mtime.isoformat())
        self.assertEqual(summary["board_watermark"], board_mtime.isoformat())
        self.assertEqual(summary["input_watermark"], board_mtime.isoformat())
        self.assertEqual(summary["watermark_source"], "board_generated_at")
        self.assertEqual(summary["counts"]["open"], 3)
        self.assertEqual(summary["counts"]["covered"], 1)
        self.assertEqual(summary["counts"]["actionable"], 2)
        self.assertEqual(summary["counts"]["low_signal"], 1)
        self.assertEqual(summary["board_stats"]["open_group_count"], 3)

    def test_finalize_session_collect_summary_accepts_nested_summary_legacy_aliases(self):
        session = self.module.create_session("self_iterate_collect", run_id="run-1", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "collect done",
                extra_meta={
                    "snapshot_kind": "self_iterate_collect",
                    "collect_summary": {
                        "board_path": "/tmp/board.json",
                        "payload_path": "/tmp/payload.json",
                        "generated_at": "2026-03-17T06:00:00+00:00",
                        "input_source": "legacy_collect",
                        "board_stats": {
                            "group_count": 4,
                            "open_group_count": 3,
                            "covered_group_count": 1,
                            "actionable_group_count": 2,
                            "low_signal_group_count": 1,
                        },
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["collect_summary"]["board_generated_at"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["review_input_source"], "legacy_collect")
        self.assertEqual(finished["collect_summary"]["board_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["input_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["counts"]["total"], 4)
        self.assertEqual(finished["collect_summary"]["counts"]["open"], 3)
        self.assertEqual(finished["collect_summary"]["counts"]["covered"], 1)
        self.assertEqual(finished["collect_summary"]["counts"]["actionable"], 2)
        self.assertEqual(finished["collect_summary"]["counts"]["low_signal"], 1)
        self.assertEqual(finished["collect_summary"]["board_stats"]["open_group_count"], 3)
        self.assertEqual(finished["review_input_source"], "legacy_collect")
        self.assertEqual(finished["group_count"], 4)

    def test_finalize_session_collect_summary_accepts_previous_summary_alias(self):
        session = self.module.create_session("self_iterate_collect", run_id="run-1", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "collect done",
                extra_meta={
                    "snapshot_kind": "self_iterate_collect",
                    "collect_summary": {
                        "board_path": "/tmp/board.json",
                        "payload_path": "/tmp/payload.json",
                        "board_generated_at": "2026-03-17T06:00:00+00:00",
                        "review_input_source": "self_iterate_collect",
                        "previous_summary": {
                            "board_path": "/tmp/board-prev.json",
                            "payload_path": "/tmp/payload-prev.json",
                            "generated_at": "2026-03-16T06:00:00+00:00",
                            "board_snapshot_source": "persisted_board_snapshot",
                            "input_source": "legacy_collect",
                            "watermark_source": "board_generated_at",
                        },
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["collect_summary"]["previous_board_path"], "/tmp/board-prev.json")
        self.assertEqual(finished["collect_summary"]["previous_payload_path"], "/tmp/payload-prev.json")
        self.assertEqual(finished["collect_summary"]["previous_generated_at"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["previous_board_generated_at"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["previous_input_watermark"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["previous_board_watermark"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["previous_summary"]["board_path"], "/tmp/board-prev.json")
        self.assertEqual(finished["collect_summary"]["previous_summary"]["generated_at"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["previous_collect_summary"]["payload_path"], "/tmp/payload-prev.json")
        self.assertEqual(
            finished["collect_summary"]["input_baseline"]["previous"]["board_snapshot_source"],
            "persisted_board_snapshot",
        )
        self.assertEqual(
            finished["collect_summary"]["input_baseline"]["previous"]["review_input_source"],
            "legacy_collect",
        )
        self.assertEqual(
            finished["collect_summary"]["input_baseline"]["previous"]["watermark_source"],
            "board_generated_at",
        )
        self.assertEqual(finished["previous_generated_at"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(finished["previous_board_generated_at"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(finished["previous_payload_path"], "/tmp/payload-prev.json")
        self.assertEqual(finished["previous_input_watermark"], "2026-03-16T06:00:00+00:00")
        self.assertEqual(finished["previous_board_path"], "/tmp/board-prev.json")
        self.assertEqual(finished["previous_summary"]["board_path"], "/tmp/board-prev.json")

    def test_finalize_session_collect_summary_derives_generated_at_from_board_watermark_alias(self):
        session = self.module.create_session("self_iterate_collect", run_id="run-1", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "collect done",
                extra_meta={
                    "snapshot_kind": "self_iterate_collect",
                    "collect_summary": {
                        "board_path": "/tmp/board.json",
                        "payload_path": "/tmp/payload.json",
                        "review_input_source": "self_iterate_collect",
                        "watermark_source": "board_generated_at",
                        "board_watermark": "2026-03-17T06:00:00+00:00",
                        "open_group_count": 3,
                        "covered_group_count": 1,
                        "actionable_group_count": 2,
                        "low_signal_group_count": 1,
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["collect_summary"]["board_generated_at"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["collect_summary"]["input_watermark"], "2026-03-17T06:00:00+00:00")
        self.assertEqual(finished["board_generated_at"], "2026-03-17T06:00:00+00:00")

    def test_normalize_suggestion_record_coverage_recognizes_collect_summary_previous_board_watermark_alias(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "headline": "为 collect 阶段补统一增量摘要与输入水位",
                "source_task": "vuln_pipeline_self_iterate_collect",
                "source_snapshot_kind": "self_iterate_collect",
                "collect_summary": {
                    "board_path": "/tmp/board.json",
                    "payload_path": "/tmp/payload.json",
                    "board_generated_at": "2026-03-17T06:00:00+00:00",
                    "review_input_source": "self_iterate_collect",
                    "previous_board_watermark": "2026-03-16T06:00:00+00:00",
                    "open_group_count": 3,
                    "covered_group_count": 1,
                    "actionable_group_count": 2,
                    "low_signal_group_count": 1,
                },
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_collect_incremental_summary")
        self.assertEqual(normalized["template_id"], "fallback.self_iterate_collect_incremental_summary")

    def test_normalize_suggestion_record_coverage_recognizes_collect_summary_board_watermark_generated_at_alias(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "headline": "为 collect 阶段补统一增量摘要与输入水位",
                "source_task": "vuln_pipeline_self_iterate_collect",
                "source_snapshot_kind": "self_iterate_collect",
                "collect_summary": {
                    "board_path": "/tmp/board.json",
                    "payload_path": "/tmp/payload.json",
                    "review_input_source": "self_iterate_collect",
                    "watermark_source": "board_generated_at",
                    "board_watermark": "2026-03-17T06:00:00+00:00",
                    "open_group_count": 3,
                    "covered_group_count": 1,
                    "actionable_group_count": 2,
                    "low_signal_group_count": 1,
                },
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_collect_incremental_summary")
        self.assertEqual(normalized["template_id"], "fallback.self_iterate_collect_incremental_summary")

    def test_finalize_session_carries_wake_contract_into_finish_event(self):
        session = self.module.create_session("tick", run_id="run-1", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "tick idle",
                extra_meta={
                    "decision": "noop",
                    "reason_code": "queue_empty",
                    "trigger_source": "tick",
                    "handoff_token": "tick:queue_empty:test",
                    "source_cursor": "2026-03-16T04:00:00+00:00",
                    "handled_cursor": "2026-03-16T04:00:00+00:00",
                    "input_watermark": "2026-03-16T04:00:00+00:00",
                    "handled_watermark": "2026-03-16T04:00:00+00:00",
                    "next_poll_hint": "2026-03-16T04:00:30+00:00",
                    "blocking_key": "queue_empty",
                    "compare_key": "queue_empty",
                    "candidate_run_count": 0,
                    "runnable_count": 0,
                    "blocked_reason_counts": {},
                    "scan_cost_ms": 4,
                    "next_eligible_at": "",
                    "next_expected_trigger": "queue_event",
                    "representative_runs": [],
                    "blocking_samples": [
                        {
                            "reason_code": "queue_empty",
                            "blocking_key": "queue_empty",
                            "summary": "no active runs were eligible in this tick",
                        }
                    ],
                    "decision_basis": {
                        "decision": "noop",
                        "reason_code": "queue_empty",
                        "trigger_source": "tick",
                        "compare_key": "queue_empty",
                        "next_expected_trigger": "queue_event",
                    },
                    "wake_source": "queue_event",
                    "recommended_sleep_ms": 30000,
                    "resume_token": "tick:queue_empty:test",
                    "next_expected_event_ts": "2026-03-16T04:00:30+00:00",
                    "next_eligible_contract": {
                        "next_eligible_at": "",
                        "scan_cost_ms": 4,
                        "candidate_run_count": 0,
                        "runnable_count": 0,
                        "blocked_reason_counts": {},
                    },
                    "wake_contract": {
                        "wake_source": "queue_event",
                        "recommended_sleep_ms": 30000,
                        "resume_token": "tick:queue_empty:test",
                        "next_expected_event_ts": "2026-03-16T04:00:30+00:00",
                    },
                    "lock_state": "busy_healthy",
                    "lock_owner_run_id": "run-lock",
                    "lock_stage": "AUDIT",
                    "owner_heartbeat_age_ms": 4200,
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(parsed[-1]["message"], "session finished")
        self.assertEqual(finished["coverage_key"], "tick_lock_wait_context")
        self.assertEqual(finished["template_id"], "fallback.tick_lock_wait_context")
        self.assertIn("tick_lock_wait_context", finished["coverage_families"])
        self.assertIn("tick_idle_summary", finished["coverage_families"])
        self.assertIn("tick_wake_contract", finished["coverage_families"])
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "queue_empty")
        self.assertEqual(finished["trigger_source"], "tick")
        self.assertEqual(finished["handoff_token"], "tick:queue_empty:test")
        self.assertEqual(finished["source_cursor"], "2026-03-16T04:00:00+00:00")
        self.assertEqual(finished["handled_cursor"], "2026-03-16T04:00:00+00:00")
        self.assertEqual(finished["input_watermark"], "2026-03-16T04:00:00+00:00")
        self.assertEqual(finished["handled_watermark"], "2026-03-16T04:00:00+00:00")
        self.assertEqual(finished["next_poll_hint"], "2026-03-16T04:00:30+00:00")
        self.assertEqual(finished["blocking_key"], "queue_empty")
        self.assertEqual(finished["compare_key"], "queue_empty")
        self.assertEqual(finished["candidate_run_count"], 0)
        self.assertEqual(finished["runnable_count"], 0)
        self.assertEqual(finished["blocked_reason_counts"], {})
        self.assertEqual(finished["scan_cost_ms"], 4)
        self.assertEqual(finished["next_eligible_at"], "")
        self.assertEqual(finished["next_expected_trigger"], "queue_event")
        self.assertEqual(finished["representative_runs"], [])
        self.assertEqual(finished["blocking_samples"][0]["reason_code"], "queue_empty")
        self.assertEqual(finished["decision_basis"]["compare_key"], "queue_empty")
        self.assertEqual(finished["wake_source"], "queue_event")
        self.assertEqual(finished["recommended_sleep_ms"], 30000)
        self.assertEqual(finished["resume_token"], "tick:queue_empty:test")
        self.assertEqual(finished["next_expected_event_ts"], "2026-03-16T04:00:30+00:00")
        self.assertEqual(finished["next_eligible_contract"]["candidate_run_count"], 0)
        self.assertEqual(finished["wake_contract"]["wake_source"], "queue_event")
        self.assertEqual(finished["lock_owner_run_id"], "run-lock")
        self.assertEqual(finished["lock_stage"], "AUDIT")
        self.assertEqual(finished["owner_heartbeat_age_ms"], 4200)

    def test_finalize_session_carries_watchdog_lock_wait_receipt_meta(self):
        session = self.module.create_session(
            "task_watchdog",
            run_id="run-watchdog-lock",
            meta={"repo": "owner/repo", "stage": "WATCHDOG"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "watchdog 锁被占用，跳过本轮",
                extra_meta={
                    "snapshot_kind": "watchdog_lock_wait",
                    "decision": "deferred",
                    "reason_code": "watchdog_lock_busy",
                    "skip_reason_family": "lock_wait",
                    "lock_state": "busy_healthy",
                    "lock_owner_task": "task_watchdog",
                    "lock_owner_pid": 43210,
                    "lock_owner_run_id": "20260318-task-watchdog-owner",
                    "lock_owner_session_path": "/tmp/runtime_logs/task_watchdog/session-owner.jsonl",
                    "lock_heartbeat_at": "2026-03-18T02:00:00+00:00",
                    "lock_acquired_at": "2026-03-18T01:59:58+00:00",
                    "lock_file_path": "/tmp/watchdog/.lock",
                    "lock_file_mtime": "2026-03-18T02:00:01+00:00",
                    "owner_heartbeat_age_ms": 4200,
                    "owner_latest_event_message": "watchdog owner heartbeat",
                    "owner_inference_source": "lock_metadata+runtime_session",
                    "wake_source": "watchdog_lock_release",
                    "recommended_sleep_ms": 30000,
                    "resume_token": "task_watchdog:20260318-task-watchdog-owner",
                    "next_expected_event_ts": "2026-03-18T02:00:30+00:00",
                    "wake_contract": {
                        "wake_source": "watchdog_lock_release",
                        "recommended_sleep_ms": 30000,
                        "resume_token": "task_watchdog:20260318-task-watchdog-owner",
                        "next_expected_event_ts": "2026-03-18T02:00:30+00:00",
                    },
                    "watchdog_lock_wait_receipt": {
                        "receipt_kind": "watchdog_lock_wait_receipt",
                        "lock_owner_task": "task_watchdog",
                        "lock_owner_pid": 43210,
                        "lock_owner_run_id": "20260318-task-watchdog-owner",
                        "lock_file_path": "/tmp/watchdog/.lock",
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["coverage_key"], "watchdog_lock_wait_context")
        self.assertEqual(finished["template_id"], "fallback.watchdog_lock_wait_context")
        self.assertIn("watchdog_lock_wait_context", finished["coverage_families"])
        self.assertEqual(finished["reason_code"], "watchdog_lock_busy")
        self.assertEqual(finished["skip_reason_family"], "lock_wait")
        self.assertEqual(finished["lock_owner_task"], "task_watchdog")
        self.assertEqual(finished["lock_owner_pid"], 43210)
        self.assertEqual(finished["lock_file_path"], "/tmp/watchdog/.lock")
        self.assertIn("watchdog_lock_wait_receipt", finished["resolution_coverage_aliases"])
        self.assertEqual(finished["watchdog_lock_wait_receipt"]["lock_owner_run_id"], "20260318-task-watchdog-owner")
        self.assertEqual(finished["watchdog_lock_wait_receipt"]["coverage_key"], "watchdog_lock_wait_context")
        self.assertEqual(finished["wake_contract"]["wake_source"], "watchdog_lock_release")

    def test_finalize_session_carries_watchdog_pipeline_repair_receipt_meta(self):
        session = self.module.create_session(
            "task_watchdog",
            run_id="run-watchdog-pipeline-repair",
            meta={"repo": "owner/repo", "stage": "WATCHDOG"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "watchdog 聚合账本已更新",
                extra_meta={
                    "pipeline_repair_receipt": {
                        "receipt_kind": "watchdog_pipeline_repair_receipt",
                        "coverage_key": "watchdog_pipeline_repair_receipt",
                        "candidate_run_ids": ["run-a"],
                        "repaired_run_ids": ["run-a"],
                        "checked_run_ids": ["run-a"],
                        "wake_contract": {
                            "wake_source": "approval_event",
                            "recommended_sleep_ms": 60000,
                        },
                    }
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["coverage_key"], "watchdog_pipeline_repair_receipt")
        self.assertEqual(finished["template_id"], "fallback.watchdog_pipeline_repair_receipt")
        self.assertIn("pipeline_repair_receipt", finished["coverage_families"])
        self.assertIn("pipeline_repair_receipt", finished["resolution_coverage_aliases"])
        self.assertEqual(
            finished["pipeline_repair_receipt"]["receipt_kind"],
            "watchdog_pipeline_repair_receipt",
        )

    def test_finalize_session_carries_self_iterate_execute_noop_meta(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "decision": "noop",
                    "outcome": "noop",
                    "reason_code": "mapping_only_reconcile",
                    "noop_reason_code": "mapping_only_reconcile",
                    "trigger_source": "self_iterate",
                    "apply_now_count": 0,
                    "deferred_count": 0,
                    "mark_covered_action_count": 0,
                    "code_action_count": 0,
                    "code_action_applied_count": 0,
                    "code_action_skipped_count": 0,
                    "applied_updates": 0,
                    "reconciled_updates": 1,
                    "code_change_count": 0,
                    "decision_basis": {
                        "apply_now_count": 0,
                        "deferred_count": 0,
                        "applied_updates": 0,
                        "reconciled_updates": 1,
                        "code_change_count": 0,
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "mapping_only_reconcile")
        self.assertEqual(finished["noop_reason_code"], "mapping_only_reconcile")
        self.assertEqual(finished["reconciled_updates"], 1)
        self.assertEqual(finished["code_change_count"], 0)
        self.assertEqual(finished["decision_basis"]["decision"], "noop")
        self.assertEqual(finished["decision_basis"]["reason_code"], "mapping_only_reconcile")
        self.assertEqual(finished["decision_basis"]["decision_reason"], "mapping_only_reconcile")
        self.assertEqual(finished["decision_basis"]["noop_reason_code"], "mapping_only_reconcile")
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "mapping_only_reconcile",
        )
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["next_poll_hint"],
            "SELF_ITERATE_VERIFY",
        )
        self.assertEqual(suggestion_record["source_noop_reason_code"], "mapping_only_reconcile")
        self.assertEqual(suggestion_record["source_reconciled_updates"], 1)
        self.assertEqual(suggestion_record["source_code_change_count"], 0)
        self.assertEqual(suggestion_record["source_decision_basis"]["decision"], "noop")
        self.assertEqual(suggestion_record["source_decision_basis"]["reason_code"], "mapping_only_reconcile")
        self.assertEqual(suggestion_record["source_decision_basis"]["decision_reason"], "mapping_only_reconcile")

    def test_finalize_session_backfills_self_iterate_execute_noop_top_level_fields_from_decision_basis(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-basis-only",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "apply_now_count": 1,
                    "deferred_count": 0,
                    "mark_covered_action_count": 0,
                    "code_action_count": 1,
                    "code_action_applied_count": 0,
                    "code_action_skipped_count": 1,
                    "applied_updates": 0,
                    "reconciled_updates": 0,
                    "code_change_count": 0,
                    "decision_basis": {
                        "reason_code": "all_actions_skipped",
                        "noop_reason_code": "all_actions_skipped",
                        "code_action_count": 1,
                        "code_action_applied_count": 0,
                        "code_action_skipped_count": 1,
                        "applied_updates": 0,
                        "reconciled_updates": 0,
                        "code_change_count": 0,
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["outcome"], "noop")
        self.assertEqual(finished["reason_code"], "all_actions_skipped")
        self.assertEqual(finished["noop_reason_code"], "all_actions_skipped")
        self.assertEqual(finished["decision_basis"]["decision"], "noop")
        self.assertEqual(finished["decision_basis"]["outcome"], "noop")
        self.assertEqual(finished["decision_basis"]["reason_code"], "all_actions_skipped")
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "all_actions_skipped",
        )
        self.assertEqual(suggestion_record["source_decision"], "noop")
        self.assertEqual(suggestion_record["source_reason_code"], "all_actions_skipped")
        self.assertEqual(suggestion_record["source_noop_reason_code"], "all_actions_skipped")
        self.assertEqual(suggestion_record["source_decision_basis"]["decision"], "noop")
        self.assertEqual(suggestion_record["source_decision_basis"]["reason_code"], "all_actions_skipped")

    def test_finalize_session_infers_self_iterate_execute_noop_from_counts_only_meta(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-counts-only",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "apply_now_count": 0,
                    "deferred_count": 0,
                    "applied_updates": 0,
                    "reconciled_updates": 0,
                    "code_change_count": 0,
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["outcome"], "noop")
        self.assertEqual(finished["reason_code"], "no_applicable_updates")
        self.assertEqual(finished["noop_reason_code"], "no_applicable_updates")
        self.assertEqual(finished["decision_basis"]["decision"], "noop")
        self.assertEqual(finished["decision_basis"]["reason_code"], "no_applicable_updates")
        self.assertEqual(finished["decision_basis"]["apply_now_count"], 0)
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "no_applicable_updates",
        )
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["source_cursor"],
            "self_iterate_execute:no_applicable_updates:source",
        )
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["handled_cursor"],
            "self_iterate_execute:no_applicable_updates:handled",
        )
        self.assertEqual(suggestion_record["source_decision"], "noop")
        self.assertEqual(suggestion_record["source_reason_code"], "no_applicable_updates")
        self.assertEqual(suggestion_record["source_noop_reason_code"], "no_applicable_updates")
        self.assertEqual(suggestion_record["source_decision_basis"]["decision"], "noop")
        self.assertEqual(suggestion_record["source_decision_basis"]["reason_code"], "no_applicable_updates")

    def test_finalize_session_self_iterate_execute_noop_accepts_contract_evidence_without_receipt_handoff(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-contract-evidence",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "apply_now_count": 0,
                    "deferred_count": 0,
                    "applied_updates": 0,
                    "reconciled_updates": 0,
                    "code_change_count": 0,
                    "contract_evidence": [
                        {
                            "coverage_key": "self_iterate_stage_artifact_contract",
                            "template_id": "fallback.self_iterate_stage_artifact_contract",
                            "source_path": "/tmp/self_iterate_execute.json",
                            "source_kind": "runtime_artifact",
                            "artifact_sources": {
                                "plan": {
                                    "canonical_key": "self_iterate_plan",
                                    "source_path": "/tmp/self_iterate_plan.json",
                                    "source_kind": "artifact_key",
                                }
                            },
                        }
                    ],
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "no_applicable_updates")
        self.assertEqual(finished["contract_evidence"][0]["coverage_key"], "self_iterate_stage_artifact_contract")
        self.assertEqual(
            finished["contract_evidence"][0]["receipt_handoff_contract"]["contract_kind"],
            "receipt_handoff_contract",
        )

    def test_finalize_session_infers_self_iterate_execute_mapping_only_reconcile_from_partial_counts_meta(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-partial-reconcile",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "applied_updates": 0,
                    "reconciled_updates": 2,
                    "code_change_count": 0,
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "mapping_only_reconcile")
        self.assertEqual(finished["noop_reason_code"], "mapping_only_reconcile")
        self.assertEqual(finished["decision_basis"]["apply_now_count"], 0)
        self.assertEqual(finished["decision_basis"]["deferred_count"], 0)
        self.assertEqual(finished["decision_basis"]["mark_covered_action_count"], 0)
        self.assertEqual(finished["decision_basis"]["code_action_count"], 0)
        self.assertEqual(finished["decision_basis"]["reconciled_updates"], 2)
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "mapping_only_reconcile",
        )
        self.assertEqual(suggestion_record["source_reason_code"], "mapping_only_reconcile")

    def test_finalize_session_infers_self_iterate_execute_all_actions_deferred_from_partial_counts_meta(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-partial-deferred",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "deferred_count": 2,
                    "applied_updates": 0,
                    "reconciled_updates": 0,
                    "code_change_count": 0,
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "all_actions_deferred")
        self.assertEqual(finished["noop_reason_code"], "all_actions_deferred")
        self.assertEqual(finished["decision_basis"]["apply_now_count"], 0)
        self.assertEqual(finished["decision_basis"]["deferred_count"], 2)
        self.assertEqual(finished["decision_basis"]["code_action_count"], 0)
        self.assertEqual(finished["decision_basis"]["mark_covered_action_count"], 0)
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "all_actions_deferred",
        )
        self.assertEqual(suggestion_record["source_reason_code"], "all_actions_deferred")

    def test_finalize_session_infers_self_iterate_execute_noop_from_legacy_plan_lists(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-legacy-plan",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "apply_now": [],
                    "deferred": [{"title": "later", "action_type": "defer"}],
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "all_actions_deferred")
        self.assertEqual(finished["noop_reason_code"], "all_actions_deferred")
        self.assertEqual(finished["decision_basis"]["apply_now_count"], 0)
        self.assertEqual(finished["decision_basis"]["deferred_count"], 1)
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "all_actions_deferred",
        )
        self.assertEqual(suggestion_record["source_reason_code"], "all_actions_deferred")

    def test_finalize_session_infers_self_iterate_execute_noop_from_legacy_code_changes(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-legacy-code-changes",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "code_changes": [
                        {
                            "title": "patch status output",
                            "applied": False,
                            "reason_code": "builtin_patch_already_present",
                        }
                    ],
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "builtin_fallback_nochange")
        self.assertEqual(finished["noop_reason_code"], "builtin_fallback_nochange")
        self.assertEqual(finished["decision_basis"]["apply_now_count"], 1)
        self.assertEqual(finished["decision_basis"]["code_action_count"], 1)
        self.assertEqual(finished["decision_basis"]["code_action_skipped_count"], 1)
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "builtin_fallback_nochange",
        )
        self.assertEqual(suggestion_record["source_reason_code"], "builtin_fallback_nochange")

    def test_finalize_session_infers_self_iterate_execute_noop_from_legacy_noop_reason_code_only(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-legacy-noop-reason",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "code_changes": [
                        {
                            "title": "patch status output",
                            "applied": False,
                            "decision": "noop",
                            "noop_reason_code": "builtin_fallback_nochange",
                        }
                    ],
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "builtin_fallback_nochange")
        self.assertEqual(finished["noop_reason_code"], "builtin_fallback_nochange")
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "builtin_fallback_nochange",
        )
        self.assertEqual(suggestion_record["source_reason_code"], "builtin_fallback_nochange")

    def test_finalize_session_infers_self_iterate_execute_all_actions_deferred_from_legacy_deferred_code_changes(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-legacy-deferred-code-changes",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "code_changes": [
                        {
                            "title": "patch status output",
                            "applied": False,
                            "decision": "deferred",
                            "reason_code": "waiting_approval",
                        }
                    ],
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "all_actions_deferred")
        self.assertEqual(finished["noop_reason_code"], "all_actions_deferred")
        self.assertEqual(finished["decision_basis"]["code_action_count"], 1)
        self.assertEqual(finished["decision_basis"]["code_action_deferred_count"], 1)
        self.assertEqual(finished["decision_basis"]["code_action_decision_counts"], {"deferred": 1})
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "all_actions_deferred",
        )
        self.assertEqual(suggestion_record["source_reason_code"], "all_actions_deferred")

    def test_finalize_session_infers_self_iterate_execute_all_actions_deferred_from_legacy_decision_reason_only(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-legacy-decision-reason",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "code_changes": [
                        {
                            "title": "patch status output",
                            "applied": False,
                            "decision": "deferred",
                            "decision_reason": "waiting_approval",
                        }
                    ],
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "all_actions_deferred")
        self.assertEqual(finished["noop_reason_code"], "all_actions_deferred")
        self.assertEqual(finished["decision_basis"]["code_action_deferred_count"], 1)
        self.assertEqual(finished["decision_basis"]["code_action_decision_counts"], {"deferred": 1})
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "all_actions_deferred",
        )
        self.assertEqual(suggestion_record["source_reason_code"], "all_actions_deferred")

    def test_finalize_session_preserves_self_iterate_execute_noop_provenance_and_skip_details(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-provenance",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "decision": "noop",
                    "reason_code": "all_actions_skipped",
                    "noop_reason_code": "all_actions_skipped",
                    "artifact_sources": {
                        "plan": {
                            "canonical_key": "self_iterate_plan",
                            "source_kind": "run_dir_fallback",
                            "fallback_origin": "artifact_key_missing",
                            "source_path": "/tmp/self_iterate_plan.json",
                        }
                    },
                    "canonical_artifact_sources": {
                        "self_iterate_plan": {
                            "canonical_key": "self_iterate_plan",
                            "source_kind": "run_dir_fallback",
                            "fallback_origin": "artifact_key_missing",
                            "source_path": "/tmp/self_iterate_plan.json",
                        }
                    },
                    "skipped_reason_counts": {"patch_context_mismatch": 1},
                    "skipped_action_titles": ["patch status output"],
                    "decision_basis": {
                        "apply_now_count": 1,
                        "code_action_count": 1,
                        "code_action_applied_count": 0,
                        "code_action_skipped_count": 1,
                        "applied_updates": 0,
                        "reconciled_updates": 0,
                        "code_change_count": 0,
                        "reason_code": "all_actions_skipped",
                        "noop_reason_code": "all_actions_skipped",
                        "skipped_reason_counts": {"patch_context_mismatch": 1},
                        "skipped_action_titles": ["patch status output"],
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["reason_code"], "all_actions_skipped")
        self.assertEqual(finished["skipped_reason_counts"], {"patch_context_mismatch": 1})
        self.assertEqual(finished["skipped_action_titles"], ["patch status output"])
        self.assertEqual(
            finished["artifact_sources"]["plan"]["source_kind"],
            "run_dir_fallback",
        )
        self.assertEqual(
            finished["canonical_artifact_sources"]["self_iterate_plan"]["source_kind"],
            "run_dir_fallback",
        )

    def test_finalize_session_prefers_execute_noop_reason_over_local_skip_reason(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-skip-reason",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "reason_code": "patch_context_mismatch",
                    "failure_reason": "patch hunks no longer match current file",
                    "code_changes": [
                        {
                            "title": "patch status output",
                            "action_type": "code_change",
                            "applied": False,
                            "reason_code": "patch_context_mismatch",
                            "failure_reason": "patch hunks no longer match current file",
                        }
                    ],
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "all_actions_skipped")
        self.assertEqual(finished["noop_reason_code"], "all_actions_skipped")
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["reason_code"],
            "all_actions_skipped",
        )
        self.assertEqual(suggestion_record["source_reason_code"], "all_actions_skipped")

    def test_finalize_session_normalizes_legacy_execute_skip_contract_to_noop(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-legacy-skip-contract",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "self_iterate_execute_decision_contract": {
                        "contract_version": 1,
                        "decision": "skipped",
                        "reason_code": "all_actions_deferred",
                        "decision_reason": "all_actions_deferred",
                        "noop_reason_code": "all_actions_deferred",
                        "trigger_source": "self_iterate",
                        "handoff_token": "run-execute-legacy-skip-contract:SELF_ITERATE_VERIFY",
                        "resume_token": "run-execute-legacy-skip-contract:SELF_ITERATE_VERIFY",
                        "source_cursor": "/tmp/plan.json",
                        "handled_cursor": "/tmp/execute.json",
                        "next_poll_hint": "SELF_ITERATE_VERIFY",
                        "blocking_key": "all_actions_deferred",
                        "next_expected_trigger": "SELF_ITERATE_VERIFY",
                        "decision_basis": {
                            "decision": "skipped",
                            "deferred_count": 2,
                            "reason_code": "all_actions_deferred",
                            "decision_reason": "all_actions_deferred",
                            "noop_reason_code": "all_actions_deferred",
                        },
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["snapshot_kind"], "self_iterate_execute")
        self.assertEqual(finished["reason_code"], "all_actions_deferred")
        self.assertEqual(finished["decision_basis"]["decision"], "noop")
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["decision"],
            "noop",
        )
        self.assertEqual(suggestion_record["source_decision"], "noop")
        self.assertEqual(suggestion_record["source_reason_code"], "all_actions_deferred")

    def test_finalize_session_backfills_self_iterate_execute_noop_from_nested_decision_contract(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-contract-only",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "snapshot_kind": "self_iterate_execute",
                    "self_iterate_execute_decision_contract": {
                        "contract_version": 1,
                        "decision": "noop",
                        "reason_code": "all_actions_deferred",
                        "decision_reason": "all_actions_deferred",
                        "noop_reason_code": "all_actions_deferred",
                        "trigger_source": "self_iterate",
                        "handoff_token": "run-execute-contract-only:SELF_ITERATE_VERIFY",
                        "resume_token": "run-execute-contract-only:SELF_ITERATE_VERIFY",
                        "source_cursor": "/tmp/plan.json",
                        "handled_cursor": "/tmp/execute.json",
                        "next_poll_hint": "SELF_ITERATE_VERIFY",
                        "blocking_key": "all_actions_deferred",
                        "next_expected_trigger": "SELF_ITERATE_VERIFY",
                        "decision_basis": {
                            "deferred_count": 2,
                            "reason_code": "all_actions_deferred",
                        },
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "all_actions_deferred")
        self.assertEqual(finished["noop_reason_code"], "all_actions_deferred")
        self.assertEqual(finished["decision_basis"]["decision"], "noop")
        self.assertEqual(finished["decision_basis"]["deferred_count"], 2)
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["source_cursor"],
            "/tmp/plan.json",
        )
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["handled_cursor"],
            "/tmp/execute.json",
        )
        self.assertEqual(suggestion_record["source_decision"], "noop")
        self.assertEqual(suggestion_record["source_reason_code"], "all_actions_deferred")
        self.assertEqual(
            suggestion_record["source_decision_basis"]["reason_code"],
            "all_actions_deferred",
        )

    def test_finalize_session_backfills_self_iterate_execute_noop_from_contract_only_meta(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_execute",
            run_id="run-execute-contract-only-no-snapshot",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_EXECUTE"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "execute noop",
                extra_meta={
                    "self_iterate_execute_decision_contract": {
                        "contract_version": 1,
                        "decision": "noop",
                        "reason_code": "all_actions_deferred",
                        "decision_reason": "all_actions_deferred",
                        "noop_reason_code": "all_actions_deferred",
                        "trigger_source": "self_iterate",
                        "handoff_token": "run-execute-contract-only-no-snapshot:SELF_ITERATE_VERIFY",
                        "resume_token": "run-execute-contract-only-no-snapshot:SELF_ITERATE_VERIFY",
                        "source_cursor": "/tmp/plan.json",
                        "handled_cursor": "/tmp/execute.json",
                        "next_poll_hint": "SELF_ITERATE_VERIFY",
                        "blocking_key": "all_actions_deferred",
                        "next_expected_trigger": "SELF_ITERATE_VERIFY",
                        "decision_basis": {
                            "deferred_count": 3,
                            "reason_code": "all_actions_deferred",
                            "decision_reason": "all_actions_deferred",
                            "noop_reason_code": "all_actions_deferred",
                        },
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        suggestion_record = parsed[-2]["context"]["record"]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["decision"], "noop")
        self.assertEqual(finished["reason_code"], "all_actions_deferred")
        self.assertEqual(finished["noop_reason_code"], "all_actions_deferred")
        self.assertEqual(finished["snapshot_kind"], "self_iterate_execute")
        self.assertEqual(finished["plan_path"], "/tmp/plan.json")
        self.assertEqual(finished["execute_path"], "/tmp/execute.json")
        self.assertEqual(finished["decision_basis"]["deferred_count"], 3)
        self.assertEqual(
            finished["self_iterate_execute_decision_contract"]["source_cursor"],
            "/tmp/plan.json",
        )
        self.assertEqual(suggestion_record["source_decision"], "noop")
        self.assertEqual(suggestion_record["source_reason_code"], "all_actions_deferred")
        self.assertEqual(
            suggestion_record["source_decision_basis"]["deferred_count"],
            3,
        )

    def test_finalize_session_carries_self_iterate_report_short_circuit_meta(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_report",
            run_id="run-report",
            meta={"repo": "owner/repo", "stage": "SELF_ITERATE_REPORT"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "report done",
                extra_meta={
                    "snapshot_kind": "self_iterate_report",
                    "brief_path": "/tmp/self_iterate_brief.md",
                    "report_path": "/tmp/self_iterate_report.json",
                    "decision": "skipped",
                    "outcome": "fallback",
                    "reason_code": "codex_exec_timeout",
                    "decision_reason": "codex_exec_timeout",
                    "short_circuit_path": "codex_unavailable",
                    "summary_headline": "fallback",
                    "used_fallback_summary": True,
                    "trigger_source": "self_iterate",
                    "handoff_token": "run-report:DONE",
                    "resume_token": "run-report:DONE",
                    "source_cursor": "/tmp/after-board.json",
                    "handled_cursor": "/tmp/self_iterate_report.json",
                    "next_poll_hint": "DONE",
                    "blocking_key": "codex_exec_timeout",
                    "next_expected_trigger": "DONE",
                    "wake_source": "stage_transition",
                    "recommended_sleep_ms": 0,
                    "next_expected_event_ts": "2026-03-17T10:00:00+00:00",
                    "wake_contract": {
                        "wake_source": "stage_transition",
                        "recommended_sleep_ms": 0,
                        "resume_token": "run-report:DONE",
                        "next_expected_event_ts": "2026-03-17T10:00:00+00:00",
                    },
                    "decision_basis": {
                        "decision": "skipped",
                        "outcome": "fallback",
                        "reason_code": "codex_exec_timeout",
                        "decision_reason": "codex_exec_timeout",
                        "short_circuit_path": "codex_unavailable",
                        "used_fallback_summary": True,
                        "next_expected_trigger": "DONE",
                        "wake_source": "stage_transition",
                        "recommended_sleep_ms": 0,
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["brief_path"], "/tmp/self_iterate_brief.md")
        self.assertEqual(finished["report_path"], "/tmp/self_iterate_report.json")
        self.assertEqual(finished["decision"], "skipped")
        self.assertEqual(finished["reason_code"], "codex_exec_timeout")
        self.assertEqual(finished["short_circuit_path"], "codex_unavailable")
        self.assertEqual(finished["summary_headline"], "fallback")
        self.assertTrue(finished["used_fallback_summary"])
        self.assertEqual(finished["next_expected_trigger"], "DONE")
        self.assertEqual(finished["wake_source"], "stage_transition")
        self.assertEqual(finished["recommended_sleep_ms"], 0)
        self.assertEqual(finished["decision_basis"]["short_circuit_path"], "codex_unavailable")
        self.assertTrue(finished["decision_basis"]["used_fallback_summary"])

    def test_finalize_session_carries_self_iterate_start_resolution_alias_lists(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_start",
            run_id="_self_iterate",
            meta={"repo": "_self_iterate", "stage": "SELF_ITERATE_COLLECT"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "self iterate start",
                extra_meta={
                    "snapshot_kind": "self_iterate_start",
                    "created_run_id": "run-self-iterate-1",
                    "source_repo": "_self_iterate",
                    "start_stage": "SELF_ITERATE_COLLECT",
                    "self_iterate_start_contract_path": "/tmp/self_iterate_start.json",
                    "startup_contract_path": "/tmp/self_iterate_start.json",
                    "decision": "handoff",
                    "reason_code": "self_iterate_start_created",
                    "trigger_source": "self_iterate_start",
                    "handoff_token": "run-self-iterate-1",
                    "resume_token": "run-self-iterate-1",
                    "self_iterate_start_contract": {
                        "created_run_id": "run-self-iterate-1",
                        "source_repo": "_self_iterate",
                        "start_stage": "SELF_ITERATE_COLLECT",
                        "entrypoint_mode": "standalone",
                        "trigger_reason": "self_iterate_start",
                        "expected_next_stage": "SELF_ITERATE_COLLECT",
                        "resume_token": "run-self-iterate-1",
                        "idempotency_key": "_self_iterate",
                        "compatibility_mode": "additive_backward_compatible",
                        "self_iterate_start_contract_path": "/tmp/self_iterate_start.json",
                        "startup_contract_path": "/tmp/self_iterate_start.json",
                        "decision": "handoff",
                        "reason_code": "self_iterate_start_created",
                        "trigger_source": "self_iterate_start",
                        "handoff_token": "run-self-iterate-1",
                        "lineage_bridge_coverage_key": "self_iterate_start_lineage_bridge",
                        "lineage_bridge_template_id": "fallback.self_iterate_start_lineage_bridge",
                    },
                    "self_iterate_start_lineage_bridge": {
                        "coverage_key": "self_iterate_start_lineage_bridge",
                        "template_id": "fallback.self_iterate_start_lineage_bridge",
                        "canonical_coverage_key": "self_iterate_start_contract",
                        "canonical_template_id": "fallback.self_iterate_start_contract",
                        "created_run_id": "run-self-iterate-1",
                        "source_repo": "_self_iterate",
                        "start_stage": "SELF_ITERATE_COLLECT",
                        "decision": "handoff",
                        "reason_code": "self_iterate_start_created",
                        "trigger_source": "self_iterate_start",
                        "handoff_token": "run-self-iterate-1",
                        "resume_token": "run-self-iterate-1",
                        "self_iterate_start_contract_path": "/tmp/self_iterate_start.json",
                        "startup_contract_path": "/tmp/self_iterate_start.json",
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["coverage_key"], "self_iterate_start_contract")
        self.assertEqual(finished["template_id"], "fallback.self_iterate_start_contract")
        self.assertIn("self_iterate_start_contract", finished["coverage_families"])
        self.assertIn("self_iterate_start_lineage_bridge", finished["coverage_families"])
        self.assertIn("fallback.self_iterate_start_contract", finished["template_families"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", finished["template_families"])
        self.assertIn("self_iterate_start_contract", finished["resolution_coverage_aliases"])
        self.assertIn("self_iterate_start_lineage_bridge", finished["resolution_coverage_aliases"])
        self.assertIn("fallback.self_iterate_start_contract", finished["resolution_template_aliases"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", finished["resolution_template_aliases"])
        self.assertEqual(finished["created_run_id"], "run-self-iterate-1")
        self.assertEqual(finished["source_repo"], "_self_iterate")
        self.assertEqual(finished["start_stage"], "SELF_ITERATE_COLLECT")
        self.assertEqual(finished["source_lineage_bridge_coverage_key"], "self_iterate_start_lineage_bridge")
        self.assertEqual(
            finished["source_lineage_bridge_template_id"],
            "fallback.self_iterate_start_lineage_bridge",
        )
        self.assertEqual(finished["self_iterate_start_contract_path"], "/tmp/self_iterate_start.json")
        self.assertEqual(finished["startup_contract_path"], "/tmp/self_iterate_start.json")
        self.assertEqual(
            finished["self_iterate_start_lineage_bridge"]["bridge_kind"],
            "deterministic_reconcile_lineage_bridge",
        )
        self.assertEqual(
            finished["self_iterate_start_contract"]["self_iterate_start_contract_path"],
            "/tmp/self_iterate_start.json",
        )
        self.assertEqual(
            finished["self_iterate_start_lineage_bridge"]["resolution_coverage_aliases"],
            ["self_iterate_start_contract", "self_iterate_start_lineage_bridge"],
        )

    def test_finalize_session_accepts_generic_self_iterate_start_bridge_aliases(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_start",
            run_id="_self_iterate",
            meta={"repo": "_self_iterate", "stage": "SELF_ITERATE_COLLECT"},
        )

        generic_bridge = {
            "coverage_key": "self_iterate_start_lineage_bridge",
            "template_id": "fallback.self_iterate_start_lineage_bridge",
            "canonical_coverage_key": "self_iterate_start_contract",
            "canonical_template_id": "fallback.self_iterate_start_contract",
            "created_run_id": "run-self-iterate-bridge-only",
            "source_repo": "_self_iterate",
            "start_stage": "SELF_ITERATE_COLLECT",
            "decision": "handoff",
            "reason_code": "self_iterate_start_created",
            "trigger_source": "self_iterate_start",
            "handoff_token": "run-self-iterate-bridge-only",
            "resume_token": "run-self-iterate-bridge-only",
        }
        generic_lineage = {
            "mode": "bridge",
            "coverage_key": "self_iterate_start_contract",
            "template_id": "fallback.self_iterate_start_contract",
            "bridge": dict(generic_bridge),
        }

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "self iterate start",
                extra_meta={
                    "snapshot_kind": "self_iterate_start",
                    "created_run_id": "run-self-iterate-bridge-only",
                    "source_repo": "_self_iterate",
                    "start_stage": "SELF_ITERATE_COLLECT",
                    "entrypoint_mode": "standalone",
                    "trigger_reason": "self_iterate_start",
                    "expected_next_stage": "SELF_ITERATE_COLLECT",
                    "resume_token": "run-self-iterate-bridge-only",
                    "idempotency_key": "_self_iterate",
                    "compatibility_mode": "additive_backward_compatible",
                    "decision": "handoff",
                    "reason_code": "self_iterate_start_created",
                    "trigger_source": "self_iterate_start",
                    "handoff_token": "run-self-iterate-bridge-only",
                    "self_iterate_start_contract": {
                        "created_run_id": "run-self-iterate-bridge-only",
                        "source_repo": "_self_iterate",
                        "start_stage": "SELF_ITERATE_COLLECT",
                        "entrypoint_mode": "standalone",
                        "trigger_reason": "self_iterate_start",
                        "expected_next_stage": "SELF_ITERATE_COLLECT",
                        "resume_token": "run-self-iterate-bridge-only",
                        "idempotency_key": "_self_iterate",
                        "compatibility_mode": "additive_backward_compatible",
                        "decision": "handoff",
                        "reason_code": "self_iterate_start_created",
                        "trigger_source": "self_iterate_start",
                        "handoff_token": "run-self-iterate-bridge-only",
                    },
                    "bridge": dict(generic_bridge),
                    "lineage": dict(generic_lineage),
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["self_iterate_start_lineage_bridge"]["coverage_key"], "self_iterate_start_lineage_bridge")
        self.assertEqual(finished["bridge"]["coverage_key"], "self_iterate_start_lineage_bridge")
        self.assertEqual(finished["lineage"]["coverage_key"], "self_iterate_start_contract")
        self.assertEqual(finished["lineage"]["bridge"]["template_id"], "fallback.self_iterate_start_lineage_bridge")
        self.assertEqual(
            finished["self_iterate_start_contract"]["bridge"]["canonical_coverage_key"],
            "self_iterate_start_contract",
        )
        self.assertEqual(
            finished["self_iterate_start_contract"]["lineage"]["bridge"]["coverage_key"],
            "self_iterate_start_lineage_bridge",
        )
        self.assertIn("self_iterate_start_lineage_bridge", finished["resolution_coverage_aliases"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", finished["resolution_template_aliases"])
        self.assertEqual(
            finished["resolution_coverage_keys"],
            ["self_iterate_start_contract", "self_iterate_start_lineage_bridge"],
        )
        self.assertEqual(
            finished["bridge_resolution_template_ids"],
            ["fallback.self_iterate_start_contract", "fallback.self_iterate_start_lineage_bridge"],
        )
        self.assertEqual(
            finished["lineage"]["lineage_bridge_resolution_coverage_keys"],
            ["self_iterate_start_contract", "self_iterate_start_lineage_bridge"],
        )

    def test_finalize_session_assigns_status_dual_track_canonical_family(self):
        session = self.module.create_session("vuln_pipeline_status", run_id="status-1", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            suggestion = self.module.finalize_session(
                session,
                "ok",
                "status view",
                extra_meta={
                    "snapshot_kind": "status_view",
                    "render_mode": "json",
                    "run_count": 1,
                    "summary_path": "/tmp/status_summary.json",
                },
            )

        self.assertEqual(suggestion["coverage_key"], "status_dual_track_snapshot")
        self.assertEqual(suggestion["template_id"], "fallback.status_dual_track_snapshot")
        self.assertIn("status_dual_track_snapshot", suggestion["coverage_families"])
        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["coverage_key"], "status_dual_track_snapshot")
        self.assertEqual(finished["template_id"], "fallback.status_dual_track_snapshot")

    def test_normalize_suggestion_record_coverage_supports_task_and_session_path_variants(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "task": "vuln_pipeline_tick",
                "session_paths": ["/tmp/vuln_pipeline_tick/session-lock.jsonl"],
                "decision": "deferred",
                "reason_code": "tick_lock_busy_healthy",
                "lock_state": "busy_healthy",
                "wake_source": "tick_lock_release",
                "source_evidence": [
                    {
                        "message": "tick 锁被占用，等待释放",
                        "context": "reason_code=tick_lock_busy_healthy",
                    }
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "tick_lock_wait_context")
        self.assertEqual(normalized["template_id"], "fallback.tick_lock_wait_context")
        self.assertIn("tick_lock_wait_context", normalized["coverage_families"])
        self.assertIn("tick_wake_contract", normalized["coverage_families"])

    def test_normalize_suggestion_record_coverage_supports_watchdog_lock_wait_variants(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "task": "task_watchdog",
                "session_paths": ["/tmp/task_watchdog/session-lock.jsonl"],
                "decision": "deferred",
                "reason_code": "watchdog_lock_busy",
                "lock_state": "busy_healthy",
                "wake_source": "watchdog_lock_release",
                "watchdog_lock_wait_receipt": {
                    "receipt_kind": "watchdog_lock_wait_receipt",
                    "lock_owner_task": "task_watchdog",
                },
                "source_evidence": [
                    {
                        "message": "watchdog 锁被占用，跳过本轮",
                        "context": "reason_code=watchdog_lock_busy",
                    }
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "watchdog_lock_wait_context")
        self.assertEqual(normalized["template_id"], "fallback.watchdog_lock_wait_context")
        self.assertIn("watchdog_lock_wait_context", normalized["coverage_families"])
        self.assertIn("watchdog_lock_wait_receipt", normalized["resolution_coverage_keys"])

    def test_normalize_suggestion_record_coverage_supports_watchdog_pipeline_repair_receipt(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "task": "task_watchdog",
                "session_paths": ["/tmp/task_watchdog/session-repair.jsonl"],
                "pipeline_repair_receipt": {
                    "receipt_kind": "watchdog_pipeline_repair_receipt",
                    "coverage_key": "watchdog_pipeline_repair_receipt",
                    "candidate_run_ids": ["run-a"],
                },
                "source_evidence": [
                    {
                        "message": "watchdog aggregate ledger status",
                        "context": "pipeline_repair_receipt=1",
                    }
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "watchdog_pipeline_repair_receipt")
        self.assertEqual(normalized["template_id"], "fallback.watchdog_pipeline_repair_receipt")
        self.assertIn("pipeline_repair_receipt", normalized["coverage_families"])
        self.assertIn("pipeline_repair_receipt", normalized["resolution_coverage_keys"])

    def test_normalize_suggestion_record_coverage_supports_reprove_structured_poc_handoff(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "2e5641664bd91428",
                "task": "vuln_pipeline",
                "reprove_structured_poc_handoff": {
                    "receipt_kind": "reprove_structured_poc_handoff",
                    "coverage_key": "reprove_structured_poc_handoff",
                    "parse_failure_reason_codes": ["poc_reference_not_parsed"],
                    "items": [
                        {
                            "vuln_id": "VULN-001",
                            "parse_failure_reason_code": "poc_reference_not_parsed",
                        }
                    ],
                },
            }
        )

        self.assertEqual(normalized["coverage_key"], "reprove_structured_poc_handoff")
        self.assertEqual(normalized["template_id"], "fallback.reprove_structured_poc_handoff")
        self.assertIn("reprove_structured_poc_handoff", normalized["coverage_families"])
        self.assertIn("reprove_structured_poc_handoff", normalized["resolution_coverage_keys"])

    def test_normalize_suggestion_record_coverage_bridges_target_collection_no_change_history(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-target-no-change",
                "headline": "把“已处理过”升级为一等 noop 结果",
                "suggestion": "保持基于 handled_ts/latest_ts 的快速去重，并把 skip_reason=no_new_delta 与 recommended_next_action=noop 固化。",
                "source_task": "target_collection_intake",
                "evidence": [
                    {
                        "message": "目标收集结果已处理过",
                        "context": "{\"handled_ts\": 1773623001986, \"latest_ts\": 1773623001986}",
                    }
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "compare_context_contract")
        self.assertEqual(normalized["template_id"], "fallback.compare_context_contract")
        self.assertIn("compare_context_contract", normalized["coverage_families"])
        self.assertIn("structured_decision_receipt", normalized["coverage_families"])
        self.assertIn("compare_context_contract", normalized["resolution_coverage_keys"])
        self.assertIn("structured_decision_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.compare_context_contract", normalized["resolution_template_ids"])
        self.assertIn("fallback.structured_decision_receipt", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_bridges_target_collection_no_change_watermark_fields(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-target-no-change-watermark",
                "headline": "补齐 no-change 历史建议的主 coverage key",
                "source_task": "target_collection_intake",
                "handled_ts": 1773623001986,
                "latest_ts": 1773623001986,
            }
        )

        self.assertEqual(normalized["coverage_key"], "compare_context_contract")
        self.assertEqual(normalized["template_id"], "fallback.compare_context_contract")
        self.assertIn("compare_context_contract", normalized["coverage_families"])
        self.assertIn("structured_decision_receipt", normalized["coverage_families"])

    def test_normalize_suggestion_record_coverage_recognizes_stage_runtime_diagnostic_contract_history(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-stage-runtime",
                "headline": "把阶段租约与 completion_token 诊断纳入 capability gate",
                "suggestion": "保留现有 stage_runtime_contract 输出，并把 lease_status/completion_token/previous_completion_token 作为可收敛合同暴露。",
                "source_task": "vuln_pipeline_tick",
                "evidence": [
                    {
                        "message": "stage runtime contract",
                        "context": "lease_status=completed; completion_token=pre_clean-finished; previous_completion_token=pre_clean-finished",
                    }
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "stage_runtime_diagnostic_contract")
        self.assertEqual(normalized["template_id"], "fallback.stage_runtime_diagnostic_contract")
        self.assertIn("stage_runtime_diagnostic_contract", normalized["coverage_families"])
        self.assertIn("stage_runtime_diagnostic_contract", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.stage_runtime_diagnostic_contract", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_stage_entry_preflight_history(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "24d5c96cf0341b0a",
                "headline": "保持当前交接策略，补齐阶段入口预检",
                "suggestion": "保持当前阶段交接与受控回退策略不变，并把下一步优化集中到统一阶段入口 preflight + 重试门控，产出标准 preflight receipt。",
                "source_task": "vuln_pipeline_run",
            }
        )

        self.assertEqual(normalized["coverage_key"], "stage_runtime_diagnostic_contract")
        self.assertEqual(normalized["template_id"], "fallback.stage_runtime_diagnostic_contract")
        self.assertIn("stage_runtime_diagnostic_contract", normalized["coverage_families"])
        self.assertIn("stage_runtime_diagnostic_contract", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.stage_runtime_diagnostic_contract", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_adapter_preflight_snapshot_history(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-send-mail-adapter-preflight",
                "headline": "给 SEND_MAIL 增加 execution package / adapter preflight snapshot",
                "suggestion": "在 SEND_MAIL 真正发信前输出 execution package，记录 adapter preflight、compose readiness、关键控件探测和预检快照。",
                "source_task": "vuln_pipeline_run",
            }
        )

        self.assertEqual(normalized["coverage_key"], "stage_runtime_diagnostic_contract")
        self.assertEqual(normalized["template_id"], "fallback.stage_runtime_diagnostic_contract")
        self.assertIn("stage_runtime_diagnostic_contract", normalized["coverage_families"])
        self.assertIn("stage_runtime_diagnostic_contract", normalized["resolution_coverage_keys"])

    def test_normalize_suggestion_record_coverage_accepts_legacy_stage_runtime_contract_aliases(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-stage-runtime-legacy-alias",
                "coverage_key": "stage_runtime_contract",
                "template_id": "fallback.stage_runtime_contract",
            }
        )

        self.assertEqual(normalized["coverage_key"], "stage_runtime_diagnostic_contract")
        self.assertEqual(normalized["template_id"], "fallback.stage_runtime_diagnostic_contract")
        self.assertIn("stage_runtime_diagnostic_contract", normalized["coverage_families"])
        self.assertIn("stage_runtime_contract", normalized["coverage_families"])
        self.assertIn("fallback.stage_runtime_contract", normalized["template_families"])
        self.assertIn("stage_runtime_diagnostic_contract", normalized["resolution_coverage_keys"])

    def test_normalize_suggestion_record_coverage_recognizes_tick_run_advanced_receipt_history(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-tick-run-advanced",
                "headline": "统一成功推进摘要",
                "suggestion": "保持 tick 单次推进策略，并把成功推进统一成结构化推进回执。",
                "source_task": "vuln_pipeline_tick",
                "evidence": [
                    {
                        "message": "tick 已推进一个 run",
                        "context": "{\"run_id\": \"20260316-092023-jenkins-5rfcwp\"}",
                    }
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "tick_run_advanced_receipt")
        self.assertEqual(normalized["template_id"], "fallback.tick_run_advanced_receipt")
        self.assertIn("tick_run_advanced_receipt", normalized["coverage_families"])
        self.assertIn("tick_run_advanced_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("tick_run_advanced_history_bridge", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.tick_run_advanced_receipt", normalized["resolution_template_ids"])
        self.assertIn("fallback.tick_run_advanced_history_bridge", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_tick_run_advanced_resolution_aliases(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-tick-run-advanced-alias-only",
                "headline": "旧 tick success 只带 resolution alias",
                "resolution_coverage_aliases": ["tick_run_advanced_history_bridge"],
                "resolution_template_aliases": ["fallback.tick_run_advanced_history_bridge"],
            }
        )

        self.assertEqual(normalized["coverage_key"], "tick_run_advanced_receipt")
        self.assertEqual(normalized["template_id"], "fallback.tick_run_advanced_receipt")
        self.assertIn("tick_run_advanced_receipt", normalized["coverage_families"])
        self.assertIn("tick_run_advanced_history_bridge", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.tick_run_advanced_history_bridge", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_tick_run_advanced_builder_alias(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-tick-run-advanced-builder-alias",
                "headline": "显式暴露 build_tick_run_advanced_receipt 能力",
                "coverage_key": "build_tick_run_advanced_receipt",
                "template_id": "fallback.build_tick_run_advanced_receipt",
            }
        )

        self.assertEqual(normalized["coverage_key"], "tick_run_advanced_receipt")
        self.assertEqual(normalized["template_id"], "fallback.tick_run_advanced_receipt")
        self.assertIn("build_tick_run_advanced_receipt", normalized["capability_coverage_aliases"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", normalized["capability_template_aliases"])
        self.assertIn("build_tick_run_advanced_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_tick_run_advanced_capability_family_alias(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-tick-run-advanced-capability-family",
                "headline": "显式暴露 tick run advanced capability family",
                "coverage_key": "tick_run_advanced_receipt_capability",
                "template_id": "fallback.tick_run_advanced_receipt_capability",
            }
        )

        self.assertEqual(normalized["coverage_key"], "tick_run_advanced_receipt")
        self.assertEqual(normalized["template_id"], "fallback.tick_run_advanced_receipt")
        self.assertIn("tick_run_advanced_receipt_capability", normalized["coverage_families"])
        self.assertIn("fallback.tick_run_advanced_receipt_capability", normalized["template_families"])
        self.assertIn("tick_run_advanced_receipt_capability", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.tick_run_advanced_receipt_capability", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_tick_run_advanced_builder_resolution_aliases(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-tick-run-advanced-builder-resolution-alias",
                "headline": "旧建议只剩 builder resolution alias",
                "resolution_coverage_aliases": ["build_tick_run_advanced_receipt"],
                "resolution_template_aliases": ["fallback.build_tick_run_advanced_receipt"],
            }
        )

        self.assertEqual(normalized["coverage_key"], "tick_run_advanced_receipt")
        self.assertEqual(normalized["template_id"], "fallback.tick_run_advanced_receipt")
        self.assertIn("build_tick_run_advanced_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_tick_run_advanced_capability_alias_fields(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-tick-run-advanced-capability-fields",
                "headline": "旧记录只保留 capability alias 字段",
                "capability_coverage_aliases": ["build_tick_run_advanced_receipt"],
                "capability_template_aliases": ["fallback.build_tick_run_advanced_receipt"],
            }
        )

        self.assertEqual(normalized["coverage_key"], "tick_run_advanced_receipt")
        self.assertEqual(normalized["template_id"], "fallback.tick_run_advanced_receipt")
        self.assertIn("build_tick_run_advanced_receipt", normalized["capability_coverage_aliases"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", normalized["capability_template_aliases"])
        self.assertIn("build_tick_run_advanced_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_tick_run_advanced_legacy_alias_fields(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-tick-run-advanced-legacy-fields",
                "headline": "旧记录只保留 tick success legacy alias",
                "legacy_coverage_aliases": ["build_tick_run_advanced_receipt"],
                "legacy_template_aliases": ["fallback.build_tick_run_advanced_receipt"],
            }
        )

        self.assertEqual(normalized["coverage_key"], "tick_run_advanced_receipt")
        self.assertEqual(normalized["template_id"], "fallback.tick_run_advanced_receipt")
        self.assertIn("build_tick_run_advanced_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", normalized["resolution_template_ids"])

    def test_legacy_tick_run_advanced_bridge_payload_carries_explicit_alias_families(self):
        payload = self.module.LEGACY_SUGGESTION_RESOLUTION_ALIASES["b8ed2bc228a172c6"]

        self.assertEqual(payload["coverage_key"], "tick_run_advanced_receipt")
        self.assertEqual(payload["template_id"], "fallback.tick_run_advanced_receipt")
        self.assertIn("tick_run_advanced_receipt", payload["coverage_families"])
        self.assertIn("tick_run_advanced_history_bridge", payload["coverage_families"])
        self.assertIn("tick_run_advanced_receipt_capability", payload["coverage_families"])
        self.assertIn("fallback.tick_run_advanced_receipt", payload["template_families"])
        self.assertIn("fallback.tick_run_advanced_history_bridge", payload["template_families"])
        self.assertIn("fallback.tick_run_advanced_receipt_capability", payload["template_families"])
        self.assertIn("tick_run_advanced_history_bridge", payload["legacy_coverage_aliases"])
        self.assertIn("build_tick_run_advanced_receipt", payload["legacy_coverage_aliases"])
        self.assertIn("fallback.tick_run_advanced_history_bridge", payload["legacy_template_aliases"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", payload["legacy_template_aliases"])
        self.assertIn("build_tick_run_advanced_receipt", payload["capability_coverage_aliases"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", payload["capability_template_aliases"])
        self.assertIn("tick_run_advanced_receipt_capability", payload["resolution_coverage_aliases"])
        self.assertIn("fallback.tick_run_advanced_receipt_capability", payload["resolution_template_aliases"])
        self.assertIn("build_tick_run_advanced_receipt", payload["resolution_coverage_aliases"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", payload["resolution_template_aliases"])

    def test_legacy_self_iterate_collect_summary_bridge_payload_carries_explicit_alias_families(self):
        payload = self.module.LEGACY_SUGGESTION_RESOLUTION_ALIASES["e4187e43ff9bdb7f"]

        self.assertEqual(payload["coverage_key"], "self_iterate_collect_incremental_summary")
        self.assertEqual(payload["template_id"], "fallback.self_iterate_collect_incremental_summary")
        self.assertIn("self_iterate_collect_incremental_summary", payload["coverage_families"])
        self.assertIn("fallback.self_iterate_collect_incremental_summary", payload["template_families"])
        self.assertIn("self_iterate_collect_incremental_summary", payload["resolution_coverage_aliases"])
        self.assertIn("fallback.self_iterate_collect_incremental_summary", payload["resolution_template_aliases"])

    def test_legacy_stage_receipt_bridge_payload_carries_primary_family(self):
        payload = self.module.LEGACY_SUGGESTION_RESOLUTION_ALIASES["4ef7f93862af2964"]

        self.assertEqual(payload["coverage_key"], "stage_receipt")
        self.assertEqual(payload["template_id"], "fallback.stage_receipt")
        self.assertIn("stage_receipt", payload["coverage_families"])
        self.assertIn("fallback.stage_receipt", payload["template_families"])
        self.assertIn("stage_receipt", payload["resolution_coverage_aliases"])
        self.assertIn("fallback.stage_receipt", payload["resolution_template_aliases"])

    def test_legacy_receipt_driven_single_flight_bridge_payload_carries_primary_family(self):
        payload = self.module.LEGACY_SUGGESTION_RESOLUTION_ALIASES["5be985abfd7600c1"]

        self.assertEqual(payload["coverage_key"], "receipt_driven_single_flight_handoff")
        self.assertEqual(payload["template_id"], "fallback.receipt_driven_single_flight_handoff")
        self.assertIn("receipt_driven_single_flight_handoff", payload["coverage_families"])
        self.assertIn("stage_receipt", payload["capability_coverage_aliases"])
        self.assertIn("shared_verdict_receipt", payload["capability_coverage_aliases"])
        self.assertIn("self_iterate_stage_artifact_contract", payload["capability_coverage_aliases"])
        self.assertIn("stage_receipt", payload["resolution_coverage_aliases"])
        self.assertIn("shared_verdict_receipt", payload["resolution_coverage_aliases"])
        self.assertIn("self_iterate_stage_artifact_contract", payload["resolution_coverage_aliases"])

    def test_legacy_structured_receipt_default_fact_source_bridge_payload_carries_primary_family(self):
        payload = self.module.LEGACY_SUGGESTION_RESOLUTION_ALIASES["f4931c21f6d331aa"]

        self.assertEqual(payload["coverage_key"], "structured_receipt_default_fact_source")
        self.assertEqual(payload["template_id"], "fallback.structured_receipt_default_fact_source")
        self.assertIn("structured_receipt_default_fact_source", payload["coverage_families"])
        self.assertIn("stage_receipt", payload["capability_coverage_aliases"])
        self.assertIn("shared_verdict_receipt", payload["capability_coverage_aliases"])
        self.assertIn("self_iterate_stage_artifact_contract", payload["capability_coverage_aliases"])
        self.assertIn("stage_receipt", payload["resolution_coverage_aliases"])
        self.assertIn("shared_verdict_receipt", payload["resolution_coverage_aliases"])
        self.assertIn("self_iterate_stage_artifact_contract", payload["resolution_coverage_aliases"])

    def test_legacy_failure_receipt_bridge_payload_carries_primary_family(self):
        payload = self.module.LEGACY_SUGGESTION_RESOLUTION_ALIASES["7edb6371718790bb"]

        self.assertEqual(payload["coverage_key"], "failure_receipt")
        self.assertEqual(payload["template_id"], "fallback.failure_receipt")
        self.assertIn("failure_receipt", payload["coverage_families"])
        self.assertIn("fallback.failure_receipt", payload["template_families"])
        self.assertIn("failure_contract", payload["legacy_coverage_aliases"])
        self.assertIn("fallback.failure_contract", payload["legacy_template_aliases"])
        self.assertIn("watchdog_failure_receipt_contract", payload["resolution_coverage_aliases"])
        self.assertIn("fallback.watchdog_failure_receipt_contract", payload["resolution_template_aliases"])

    def test_legacy_cancel_receipt_bridge_payload_carries_terminal_snapshot_aliases(self):
        payload = self.module.LEGACY_SUGGESTION_RESOLUTION_ALIASES[
            self.module.CANCEL_RECEIPT_BRIDGE_FINGERPRINTS[0]
        ]

        self.assertEqual(payload["coverage_key"], "cancel_receipt")
        self.assertEqual(payload["template_id"], "fallback.cancel_receipt")
        self.assertIn("cancel_receipt", payload["coverage_families"])
        self.assertIn("cancel_terminal_snapshot", payload["coverage_families"])
        self.assertIn("fallback.cancel_receipt", payload["template_families"])
        self.assertIn("fallback.cancel_terminal_snapshot", payload["template_families"])
        self.assertIn("cancel_terminal_snapshot", payload["legacy_coverage_aliases"])
        self.assertIn("fallback.cancel_terminal_snapshot", payload["legacy_template_aliases"])
        self.assertIn("cancel_terminal_snapshot", payload["resolution_coverage_aliases"])
        self.assertIn("fallback.cancel_terminal_snapshot", payload["resolution_template_aliases"])

    def test_normalize_suggestion_record_coverage_recognizes_stage_receipt_bridge(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "4ef7f93862af2964",
                "headline": "统一阶段交接回执",
                "suggestion": "把阶段交接统一收口到单一 stage receipt family，并让 deterministic reconcile 直接消费。",
            }
        )

        self.assertEqual(normalized["coverage_key"], "stage_receipt")
        self.assertEqual(normalized["template_id"], "fallback.stage_receipt")
        self.assertIn("stage_receipt", normalized["coverage_families"])
        self.assertIn("stage_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.stage_receipt", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_receipt_driven_single_flight_bridge(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "5be985abfd7600c1",
                "headline": "统一成单票据单飞行交接",
                "suggestion": "把 receipt-driven single-flight handoff 固定成同一张权威交接票据，并让 deterministic reconcile 直接消费。",
            }
        )

        self.assertEqual(normalized["coverage_key"], "receipt_driven_single_flight_handoff")
        self.assertEqual(normalized["template_id"], "fallback.receipt_driven_single_flight_handoff")
        self.assertIn("receipt_driven_single_flight_handoff", normalized["coverage_families"])
        self.assertIn("stage_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("shared_verdict_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("self_iterate_stage_artifact_contract", normalized["resolution_coverage_keys"])

    def test_normalize_suggestion_record_coverage_recognizes_structured_receipt_default_fact_source_bridge(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "f4931c21f6d331aa",
                "headline": "把结构化回执变成默认交接事实源",
                "suggestion": "默认读取 structured receipt 作为 fact source，并复用 baseline receipt/evidence_hash 做差量校验。",
            }
        )

        self.assertEqual(normalized["coverage_key"], "structured_receipt_default_fact_source")
        self.assertEqual(normalized["template_id"], "fallback.structured_receipt_default_fact_source")
        self.assertIn("structured_receipt_default_fact_source", normalized["coverage_families"])
        self.assertIn("stage_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("shared_verdict_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("self_iterate_stage_artifact_contract", normalized["resolution_coverage_keys"])

    def test_normalize_suggestion_record_coverage_recognizes_legacy_stage_receipt_headline_variant(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "d60c615d93c77431",
                "headline": "保持当前线性流程，补齐结构化阶段回执",
                "suggestion": "保持当前“阶段完成后先产出结构化回执再交接”的策略，并把历史 headline 统一回落到现有 stage receipt family。",
                "source_task": "proton_mail_digest",
            }
        )

        self.assertEqual(normalized["coverage_key"], "stage_receipt")
        self.assertEqual(normalized["template_id"], "fallback.stage_receipt")
        self.assertIn("stage_receipt", normalized["coverage_families"])
        self.assertIn("stage_receipt", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.stage_receipt", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_entity_identity_handoff_family(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "snapshot_kind": "stage_receipt",
                "stage_receipt": {
                    "receipt_kind": "stage_receipt",
                    "stage_receipt_path": "/tmp/self_iterate_execute_stage_receipt.json",
                    "confirmed_artifact_path": "/tmp/self_iterate_execute.json",
                    "entity_identity_contract": {
                        "entity_id": "self_iterate_pipeline_run:1234abcd5678ef90",
                        "entity_kind": "self_iterate_pipeline_run",
                        "external_ids": [
                            {"kind": "run_id", "value": "run-1"},
                            {"kind": "repo", "value": "owner/repo"},
                        ],
                        "upstream_receipt_path": "/tmp/self_iterate_plan_stage_receipt.json",
                        "completion_token": "execute-finished",
                    },
                },
            }
        )

        self.assertEqual(normalized["coverage_key"], "stage_receipt")
        self.assertIn("entity_identity_contract", normalized["coverage_families"])
        self.assertIn("stable_entity_handoff", normalized["coverage_families"])
        self.assertIn("entity_identity_contract", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.entity_identity_contract", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_failure_receipt_bridge(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "7edb6371718790bb",
                "headline": "统一失败契约再交给 watchdog",
                "suggestion": "在每个阶段首次失败时就同步落一份统一的 failure_contract，并让 watchdog 优先消费。",
            }
        )

        self.assertEqual(normalized["coverage_key"], "failure_receipt")
        self.assertEqual(normalized["template_id"], "fallback.failure_receipt")
        self.assertIn("failure_receipt", normalized["coverage_families"])
        self.assertIn("failure_contract", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.failure_contract", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_tick_wake_contract_bridge(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fd06a9112a8c2855",
                "headline": "保留结构化等待态，并让 wake_contract 驱动全局调度",
                "suggestion": "优先消费 next_eligible_contract.wake_contract，再回退固定间隔。",
            }
        )

        self.assertEqual(normalized["coverage_key"], "tick_wake_contract")
        self.assertEqual(normalized["template_id"], "fallback.tick_wake_contract")
        self.assertIn("tick_wake_contract", normalized["coverage_families"])
        self.assertIn("tick_wake_contract", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.tick_wake_contract", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_same_window_shared_verdict_bridge(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "352c096b7212a86e",
                "headline": "统一多探针判定为同窗证据裁决",
                "suggestion": "要求 redirect_chain、final_url、status_family、observed_state 同窗采样并统一 verdict。",
            }
        )

        self.assertEqual(normalized["coverage_key"], "shared_verdict_receipt")
        self.assertEqual(normalized["template_id"], "fallback.shared_verdict_receipt")
        self.assertIn("shared_verdict_receipt", normalized["coverage_families"])
        self.assertIn("shared_observation_envelope", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.shared_observation_envelope", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_cancel_terminal_snapshot_bridge(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": self.module.CANCEL_RECEIPT_BRIDGE_FINGERPRINTS[0],
                "headline": "保留快速取消，补齐取消终态快照",
                "suggestion": "把 cancel_receipt / cancel_terminal_snapshot 统一桥接到现有 cancel contract，让历史建议直接对齐取消回执。",
            }
        )

        self.assertEqual(normalized["coverage_key"], "cancel_receipt")
        self.assertEqual(normalized["template_id"], "fallback.cancel_receipt")
        self.assertIn("cancel_receipt", normalized["coverage_families"])
        self.assertIn("cancel_terminal_snapshot", normalized["coverage_families"])
        self.assertIn("cancel_terminal_snapshot", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.cancel_terminal_snapshot", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_stage_artifact_contract_history(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "a523b80585dc752f",
                "headline": "统一阶段产物契约并集中解析",
                "suggestion": "由单一 resolver 负责 canonical key、别名兼容、缺失分类和结构化输出。",
                "evidence": [
                    {
                        "message": "阶段完成，进入 SELF_ITERATE_EXECUTE completion=self_iterate_plan-1",
                        "context": "stage=SELF_ITERATE_EXECUTE; status=queued; repo=_self_iterate_watchdog_probe",
                    }
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_stage_artifact_contract")
        self.assertEqual(normalized["template_id"], "fallback.self_iterate_stage_artifact_contract")
        self.assertIn("self_iterate_stage_artifact_contract", normalized["coverage_families"])
        self.assertIn("self_iterate_stage_artifact_resolver", normalized["coverage_families"])
        self.assertIn("self_iterate_artifact_source_annotation", normalized["resolution_coverage_keys"])
        self.assertIn("self_iterate_receipt_lineage_handoff", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.self_iterate_stage_artifact_resolver", normalized["resolution_template_ids"])
        self.assertIn("fallback.self_iterate_artifact_source_annotation", normalized["resolution_template_ids"])
        self.assertIn("fallback.self_iterate_receipt_lineage_handoff", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_prefers_stage_artifact_primary_over_shared_verdict_default(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "a523b80585dc752f",
                "headline": "统一阶段产物契约并集中解析",
                "suggestion": "把跨阶段传递的 artifact、判因结果和下一步指令统一为一套公共契约，并由单一 resolver 负责 canonical key、别名兼容、缺失分类和结构化输出。",
                "source_task": "task",
                "source_stage": "SELF_ITERATE_EXECUTE",
                "source_status": "ok",
                "source_repo": "_self_iterate_watchdog_probe",
                "summary": "SELF_ITERATE_PLAN 已处理完成，当前进入 SELF_ITERATE_EXECUTE",
                "session_path": "/tmp/self-iterate-stage-artifact.jsonl",
                "evidence": [
                    {
                        "message": "阶段完成，进入 SELF_ITERATE_EXECUTE completion=self_iterate_plan-qgi3rdnz04hy attempt=self_iterate_plan-2",
                        "context": "stage=SELF_ITERATE_EXECUTE; status=queued; repo=_self_iterate_watchdog_probe",
                    }
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_stage_artifact_contract")
        self.assertEqual(normalized["template_id"], "fallback.self_iterate_stage_artifact_contract")
        self.assertIn("shared_verdict_receipt", normalized["coverage_families"])
        self.assertIn("self_iterate_stage_artifact_contract", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.self_iterate_stage_artifact_contract", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_accepts_dependency_capacity_failure_class_signal(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "headline": "依赖容量阻塞要结构化标注",
                "failure_class": self.module.DEPENDENCY_CAPACITY_FAILURE_CLASS,
                "reason_code": "",
                "evidence": [
                    {
                        "message": "dependency capacity blocked",
                        "context": "stage=SELF_ITERATE_VERIFY",
                    }
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], self.module.DEPENDENCY_CAPACITY_COVERAGE_KEY)
        self.assertIn(self.module.DEPENDENCY_CAPACITY_COVERAGE_KEY, normalized["coverage_families"])

    def test_legacy_stage_artifact_bridge_payload_carries_explicit_alias_families(self):
        payload = self.module.LEGACY_SUGGESTION_RESOLUTION_ALIASES["a523b80585dc752f"]

        self.assertEqual(payload["coverage_key"], "self_iterate_stage_artifact_contract")
        self.assertEqual(payload["template_id"], "fallback.self_iterate_stage_artifact_contract")
        self.assertIn("self_iterate_stage_artifact_contract", payload["coverage_families"])
        self.assertIn("self_iterate_stage_artifact_resolver", payload["coverage_families"])
        self.assertIn("self_iterate_artifact_source_annotation", payload["coverage_families"])
        self.assertIn("self_iterate_receipt_lineage_handoff", payload["coverage_families"])
        self.assertIn("self_iterate_stage_artifact_resolver", payload["legacy_coverage_aliases"])
        self.assertIn("self_iterate_artifact_source_annotation", payload["legacy_coverage_aliases"])
        self.assertIn("self_iterate_receipt_lineage_handoff", payload["legacy_coverage_aliases"])
        self.assertIn("fallback.self_iterate_stage_artifact_resolver", payload["legacy_template_aliases"])
        self.assertIn("fallback.self_iterate_artifact_source_annotation", payload["legacy_template_aliases"])
        self.assertIn("fallback.self_iterate_receipt_lineage_handoff", payload["legacy_template_aliases"])
        self.assertIn("fallback.self_iterate_stage_artifact_resolver", payload["template_families"])
        self.assertIn("fallback.self_iterate_artifact_source_annotation", payload["resolution_template_aliases"])
        self.assertIn("fallback.self_iterate_receipt_lineage_handoff", payload["resolution_template_aliases"])

    def test_normalize_failure_receipt_adds_artifact_source_and_lineage_aliases_when_present(self):
        normalized = self.module.normalize_failure_receipt(
            {
                "stage": "SEND_MAIL",
                "failure_reason": "SEND_MAIL 失败：未能解析 Proton 撰写区域关键控件 ref",
                "watchdog_repair_policy": "requeue_same_stage_for_watchdog_repair",
                "repairable": True,
                "restart_stage": "SEND_MAIL",
                "artifact_sources": {
                    "log_path": {
                        "source_path": "/tmp/send.log",
                        "source_kind": "log_path",
                    }
                },
                "lineage": {
                    "mode": "stage_receipt",
                    "parent_stage": "WAIT_MAIL_APPROVAL",
                },
            }
        )

        self.assertIn("self_iterate_artifact_source_annotation", normalized["coverage_families"])
        self.assertIn("self_iterate_receipt_lineage_handoff", normalized["coverage_families"])
        self.assertIn("self_iterate_artifact_source_annotation", normalized["resolution_coverage_keys"])
        self.assertIn("self_iterate_receipt_lineage_handoff", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.self_iterate_artifact_source_annotation", normalized["resolution_template_ids"])
        self.assertIn("fallback.self_iterate_receipt_lineage_handoff", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_adapter_failure_receipt_history(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-send-mail-adapter-failure",
                "headline": "预检失败时直接输出 adapter failure receipt",
                "suggestion": "若 SEND_MAIL adapter preflight 失败，直接落 ui_adapter_failure / adapter failure receipt，而不是只看子进程返回码。",
                "source_task": "vuln_pipeline_run",
            }
        )

        self.assertEqual(normalized["coverage_key"], "failure_receipt")
        self.assertEqual(normalized["template_id"], "fallback.failure_receipt")
        self.assertIn("failure_receipt", normalized["coverage_families"])
        self.assertIn("failure_receipt", normalized["resolution_coverage_keys"])

    def test_normalize_suggestion_record_coverage_recognizes_self_iterate_collect_incremental_summary_history(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-self-iterate-collect-summary",
                "headline": "为 collect 阶段补统一增量摘要与输入水位",
                "suggestion": "在 collect_summary 固化 board_path/payload_path/board_generated_at/review_input_source，并输出 open_group_count/covered_group_count/actionable_group_count/low_signal_group_count 与 board_watermark。",
                "source_task": "vuln_pipeline_self_iterate_collect",
                "source_snapshot_kind": "self_iterate_collect",
                "collect_summary": {
                    "board_path": "/tmp/board.json",
                    "payload_path": "/tmp/payload.json",
                    "board_generated_at": "2026-03-17T06:00:00+00:00",
                    "review_input_source": "self_iterate_collect",
                    "board_watermark": "2026-03-17T06:00:00+00:00",
                    "open_group_count": 3,
                    "covered_group_count": 1,
                    "actionable_group_count": 2,
                    "low_signal_group_count": 1,
                    "counts": {
                        "open": 3,
                        "covered": 1,
                        "actionable": 2,
                        "low_signal": 1,
                    },
                },
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_collect_incremental_summary")
        self.assertEqual(normalized["template_id"], "fallback.self_iterate_collect_incremental_summary")
        self.assertIn("self_iterate_collect_incremental_summary", normalized["coverage_families"])
        self.assertIn("self_iterate_collect_incremental_summary", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.self_iterate_collect_incremental_summary", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_self_iterate_start_contract_history(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-self-iterate-start",
                "headline": "统一“启动契约”事件",
                "suggestion": "为独立 self-iterate 启动补齐 created_run_id/start_stage/expected_next_stage/trigger_reason/resume_token。",
                "source_task": "vuln_pipeline_self_iterate_start",
                "source_snapshot_kind": "self_iterate_start",
                "source_decision": "handoff",
                "source_reason_code": "self_iterate_start_created",
                "source_created_run_id": "run-self-iterate-1",
                "source_repo": "_self_iterate_watchdog_probe",
                "source_start_stage": "SELF_ITERATE_COLLECT",
                "source_entrypoint_mode": "standalone",
                "source_expected_next_stage": "SELF_ITERATE_COLLECT",
                "source_trigger_reason": "self_iterate_start",
                "source_resume_token": "run-self-iterate-1",
                "source_compatibility_mode": "additive_backward_compatible",
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_start_contract")
        self.assertEqual(normalized["template_id"], "fallback.self_iterate_start_contract")
        self.assertIn("self_iterate_start_contract", normalized["coverage_families"])
        self.assertIn("structured_decision_receipt", normalized["coverage_families"])
        self.assertIn("self_iterate_start_contract", normalized["resolution_coverage_keys"])
        self.assertIn("self_iterate_start_lineage_bridge", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.self_iterate_start_contract", normalized["resolution_template_ids"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_self_iterate_start_lineage_bridge_alias(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-self-iterate-start-bridge",
                "headline": "补独立启动 lineage bridge",
                "coverage_key": "self_iterate_start_lineage_bridge",
                "template_id": "fallback.self_iterate_start_lineage_bridge",
                "source_lineage_bridge_coverage_key": "self_iterate_start_lineage_bridge",
                "source_lineage_bridge_template_id": "fallback.self_iterate_start_lineage_bridge",
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_start_contract")
        self.assertEqual(normalized["template_id"], "fallback.self_iterate_start_contract")
        self.assertIn("self_iterate_start_contract", normalized["coverage_families"])
        self.assertIn("self_iterate_start_lineage_bridge", normalized["coverage_families"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", normalized["template_families"])
        self.assertIn("self_iterate_start_contract", normalized["resolution_coverage_keys"])
        self.assertIn("self_iterate_start_lineage_bridge", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_self_iterate_start_lineage_bridge_family_aliases(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-self-iterate-start-bridge-families",
                "headline": "给独立启动补 bridge family aliases",
                "source_task": "vuln_pipeline_self_iterate_start",
                "snapshot_kind": "self_iterate_start",
                "created_run_id": "run-self-iterate-bridge-family",
                "source_repo": "_self_iterate_watchdog_probe",
                "start_stage": "SELF_ITERATE_COLLECT",
                "entrypoint_mode": "standalone",
                "trigger_reason": "self_iterate_start",
                "expected_next_stage": "SELF_ITERATE_COLLECT",
                "resume_token": "run-self-iterate-bridge-family",
                "decision": "handoff",
                "reason_code": "self_iterate_start_created",
                "trigger_source": "self_iterate_start",
                "handoff_token": "run-self-iterate-bridge-family",
                "compatibility_mode": "additive_backward_compatible",
                "idempotency_key": "_self_iterate_watchdog_probe",
                "lineage_mode": "bridge",
                "lineage_bridge_coverage_families": [
                    "self_iterate_start_contract",
                    "self_iterate_start_lineage_bridge",
                ],
                "lineage_bridge_template_families": [
                    "fallback.self_iterate_start_contract",
                    "fallback.self_iterate_start_lineage_bridge",
                ],
                "lineage_bridge_resolution_coverage_aliases": [
                    "self_iterate_start_contract",
                    "self_iterate_start_lineage_bridge",
                ],
                "lineage_bridge_resolution_template_aliases": [
                    "fallback.self_iterate_start_contract",
                    "fallback.self_iterate_start_lineage_bridge",
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_start_contract")
        self.assertEqual(normalized["template_id"], "fallback.self_iterate_start_contract")
        self.assertIn("self_iterate_start_contract", normalized["coverage_families"])
        self.assertIn("self_iterate_start_lineage_bridge", normalized["coverage_families"])
        self.assertIn("self_iterate_start_lineage_bridge", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_accepts_self_iterate_binding_alias_fields(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-self-iterate-binding-stage",
                "headline": "在 REVIEW→RECONCILE 之间增加主键绑定归一化步骤",
                "binding_coverage_key": "self_iterate_primary_binding_stage",
                "binding_template_id": "fallback.self_iterate_primary_binding_stage",
                "binding_resolution_coverage_aliases": [
                    "self_iterate_primary_binding_stage",
                    "self_iterate_stage_artifact_contract",
                ],
                "binding_resolution_template_aliases": [
                    "fallback.self_iterate_primary_binding_stage",
                    "fallback.self_iterate_stage_artifact_contract",
                ],
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_primary_binding_stage")
        self.assertEqual(normalized["template_id"], "fallback.self_iterate_primary_binding_stage")
        self.assertIn("self_iterate_primary_binding_stage", normalized["coverage_families"])
        self.assertIn("fallback.self_iterate_primary_binding_stage", normalized["template_families"])
        self.assertIn("self_iterate_primary_binding_stage", normalized["resolution_coverage_keys"])
        self.assertIn("self_iterate_stage_artifact_contract", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.self_iterate_primary_binding_stage", normalized["resolution_template_ids"])
        self.assertIn("fallback.self_iterate_stage_artifact_contract", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_nested_self_iterate_start_lineage_bridge(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-self-iterate-start-nested-bridge",
                "headline": "给独立启动补结构化 lineage bridge",
                "self_iterate_start_lineage_bridge": {
                    "coverage_key": "self_iterate_start_lineage_bridge",
                    "template_id": "fallback.self_iterate_start_lineage_bridge",
                    "canonical_coverage_key": "self_iterate_start_contract",
                    "canonical_template_id": "fallback.self_iterate_start_contract",
                    "created_run_id": "run-self-iterate-1",
                    "source_repo": "_self_iterate_watchdog_probe",
                    "start_stage": "SELF_ITERATE_COLLECT",
                    "decision": "handoff",
                    "reason_code": "self_iterate_start_created",
                    "trigger_source": "self_iterate_start",
                    "handoff_token": "run-self-iterate-1",
                },
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_start_contract")
        self.assertIn("self_iterate_start_contract", normalized["coverage_families"])
        self.assertIn("self_iterate_start_lineage_bridge", normalized["coverage_families"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", normalized["template_families"])
        self.assertIn("self_iterate_start_lineage_bridge", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_generic_lineage_bridge_alias(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-self-iterate-start-generic-lineage-bridge",
                "headline": "给独立启动补通用 lineage_bridge 镜像",
                "lineage_bridge": {
                    "coverage_key": "self_iterate_start_lineage_bridge",
                    "template_id": "fallback.self_iterate_start_lineage_bridge",
                    "canonical_coverage_key": "self_iterate_start_contract",
                    "canonical_template_id": "fallback.self_iterate_start_contract",
                    "created_run_id": "run-self-iterate-1",
                    "source_repo": "_self_iterate_watchdog_probe",
                    "start_stage": "SELF_ITERATE_COLLECT",
                    "decision": "handoff",
                    "reason_code": "self_iterate_start_created",
                    "trigger_source": "self_iterate_start",
                    "handoff_token": "run-self-iterate-1",
                },
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_start_contract")
        self.assertIn("self_iterate_start_contract", normalized["coverage_families"])
        self.assertIn("self_iterate_start_lineage_bridge", normalized["coverage_families"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", normalized["template_families"])
        self.assertIn("self_iterate_start_lineage_bridge", normalized["resolution_coverage_keys"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", normalized["resolution_template_ids"])

    def test_normalize_suggestion_record_coverage_recognizes_top_level_self_iterate_start_snapshot(self):
        normalized = self.module.normalize_suggestion_record_coverage(
            {
                "fingerprint": "fp-self-iterate-start-top-level",
                "headline": "独立启动直接输出结构化契约",
                "source_task": "vuln_pipeline_self_iterate_start",
                "snapshot_kind": "self_iterate_start",
                "created_run_id": "run-self-iterate-2",
                "source_repo": "_self_iterate_watchdog_probe",
                "start_stage": "SELF_ITERATE_COLLECT",
                "entrypoint_mode": "standalone",
                "trigger_reason": "self_iterate_start",
                "expected_next_stage": "SELF_ITERATE_COLLECT",
                "resume_token": "run-self-iterate-2",
                "decision": "handoff",
                "reason_code": "self_iterate_start_created",
                "trigger_source": "self_iterate_start",
                "handoff_token": "run-self-iterate-2",
                "compatibility_mode": "additive_backward_compatible",
                "idempotency_key": "_self_iterate_watchdog_probe",
                "lineage_mode": "bridge",
                "lineage_bridge_coverage_key": "self_iterate_start_lineage_bridge",
                "lineage_bridge_template_id": "fallback.self_iterate_start_lineage_bridge",
            }
        )

        self.assertEqual(normalized["coverage_key"], "self_iterate_start_contract")
        self.assertEqual(normalized["template_id"], "fallback.self_iterate_start_contract")
        self.assertIn("self_iterate_start_contract", normalized["coverage_families"])
        self.assertIn("self_iterate_start_lineage_bridge", normalized["coverage_families"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", normalized["resolution_template_ids"])

    def test_resolve_record_resolution_accepts_stage_runtime_known_fingerprint_alias(self):
        record = {
            "fingerprint": "650a7b3f30e95dee",
            "headline": "历史阶段租约建议",
        }
        resolutions = {
            "coverage_key::stage_runtime_diagnostic_contract": {
                "resolution_status": "covered",
                "coverage_key": "stage_runtime_diagnostic_contract",
                "template_id": "fallback.stage_runtime_diagnostic_contract",
                "covered_by": "unit-test",
            }
        }

        resolved = self.module.resolve_record_resolution(record, resolutions)

        self.assertEqual(resolved["resolution_status"], "covered")
        self.assertEqual(resolved["coverage_key"], "stage_runtime_diagnostic_contract")

    def test_resolve_record_resolution_accepts_tick_run_advanced_known_fingerprint_alias(self):
        record = {
            "fingerprint": "b8ed2bc228a172c6",
            "headline": "统一输出 tick 推进摘要",
        }
        resolutions = {
            "coverage_key::tick_run_advanced_receipt": {
                "resolution_status": "covered",
                "coverage_key": "tick_run_advanced_receipt",
                "template_id": "fallback.tick_run_advanced_receipt",
                "covered_by": "unit-test",
            }
        }

        resolved = self.module.resolve_record_resolution(record, resolutions)

        self.assertEqual(resolved["resolution_status"], "covered")
        self.assertEqual(resolved["coverage_key"], "tick_run_advanced_receipt")

    def test_resolve_record_resolution_accepts_tick_run_advanced_history_bridge_alias(self):
        record = {
            "fingerprint": "49b737fa80a06ad8",
            "headline": "保持单步推进，补结构化推进回执",
        }
        resolutions = {
            "coverage_key::tick_run_advanced_history_bridge": {
                "resolution_status": "covered",
                "coverage_key": "tick_run_advanced_receipt",
                "template_id": "fallback.tick_run_advanced_receipt",
                "resolution_coverage_aliases": ["tick_run_advanced_history_bridge"],
                "resolution_template_aliases": ["fallback.tick_run_advanced_history_bridge"],
                "covered_by": "unit-test",
            }
        }

        resolved = self.module.resolve_record_resolution(record, resolutions)

        self.assertEqual(resolved["resolution_status"], "covered")
        self.assertEqual(resolved["coverage_key"], "tick_run_advanced_receipt")
        self.assertIn("tick_run_advanced_history_bridge", resolved["resolution_coverage_aliases"])

    def test_resolve_record_resolution_accepts_tick_run_advanced_builder_alias(self):
        record = {
            "fingerprint": "5236be9df7040fbf",
            "headline": "把 tick 成功推进回执提升为显式 capability",
        }
        resolutions = {
            "coverage_key::build_tick_run_advanced_receipt": {
                "resolution_status": "covered",
                "coverage_key": "tick_run_advanced_receipt",
                "template_id": "fallback.tick_run_advanced_receipt",
                "resolution_coverage_aliases": ["build_tick_run_advanced_receipt"],
                "resolution_template_aliases": ["fallback.build_tick_run_advanced_receipt"],
                "covered_by": "unit-test",
            }
        }

        resolved = self.module.resolve_record_resolution(record, resolutions)

        self.assertEqual(resolved["resolution_status"], "covered")
        self.assertEqual(resolved["coverage_key"], "tick_run_advanced_receipt")
        self.assertIn("build_tick_run_advanced_receipt", resolved["resolution_coverage_aliases"])

    def test_legacy_resolution_fingerprints_for_alias_supports_tick_run_advanced_builder_alias(self):
        matched = self.module.legacy_resolution_fingerprints_for_alias(
            "build_tick_run_advanced_receipt",
            "fallback.build_tick_run_advanced_receipt",
        )

        self.assertEqual(
            sorted(matched),
            sorted(self.module.TICK_RUN_ADVANCED_RECEIPT_BRIDGE_FINGERPRINTS),
        )

    def test_legacy_resolution_fingerprints_for_alias_supports_tick_run_advanced_capability_family_alias(self):
        matched = self.module.legacy_resolution_fingerprints_for_alias(
            "tick_run_advanced_receipt_capability",
            "fallback.tick_run_advanced_receipt_capability",
        )

        self.assertEqual(
            sorted(matched),
            sorted(self.module.TICK_RUN_ADVANCED_RECEIPT_BRIDGE_FINGERPRINTS),
        )

    def test_legacy_resolution_fingerprints_for_alias_supports_stage_artifact_source_alias(self):
        matched = self.module.legacy_resolution_fingerprints_for_alias(
            "self_iterate_artifact_source_annotation",
            "fallback.self_iterate_artifact_source_annotation",
        )

        self.assertEqual(
            sorted(matched),
            sorted(self.module.SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_FINGERPRINTS),
        )

    def test_legacy_resolution_fingerprints_for_alias_supports_failure_contract_alias(self):
        matched = self.module.legacy_resolution_fingerprints_for_alias(
            "failure_contract",
            "fallback.failure_contract",
        )

        self.assertEqual(
            matched,
            ["7edb6371718790bb"],
        )

    def test_resolve_record_resolution_accepts_self_iterate_start_known_fingerprint_alias(self):
        record = {
            "fingerprint": "5e6253e4afb5e79c",
            "headline": "统一“启动契约”事件",
        }
        resolutions = {
            "coverage_key::self_iterate_start_contract": {
                "resolution_status": "covered",
                "coverage_key": "self_iterate_start_contract",
                "template_id": "fallback.self_iterate_start_contract",
                "covered_by": "unit-test",
            }
        }

        resolved = self.module.resolve_record_resolution(record, resolutions)

        self.assertEqual(resolved["resolution_status"], "covered")
        self.assertEqual(resolved["coverage_key"], "self_iterate_start_contract")
        self.assertIn("self_iterate_start_lineage_bridge", resolved["resolution_coverage_aliases"])
        self.assertIn("fallback.self_iterate_start_lineage_bridge", resolved["resolution_template_aliases"])

    def test_legacy_resolution_fingerprints_for_alias_supports_self_iterate_start_lineage_bridge(self):
        matched = self.module.legacy_resolution_fingerprints_for_alias(
            "self_iterate_start_lineage_bridge",
            "fallback.self_iterate_start_lineage_bridge",
        )

        self.assertEqual(
            matched,
            ["5e6253e4afb5e79c", "c9b91eb434e69235"],
        )

    def test_apply_suggestion_resolution_updates_persists_self_iterate_start_lineage_bridge_alias_records(self):
        update = self.module.build_resolution_update(
            resolution_status="covered",
            covered_by="scripts/vuln_pipeline.py",
            notes="covered via explicit self iterate start lineage bridge aliases",
            actor="test",
            implemented_features=["self-iterate start bridge alias"],
            compatibility_notes="backward compatible additive update",
            coverage_key="self_iterate_start_contract",
            template_id="fallback.self_iterate_start_contract",
            resolution_coverage_aliases=["self_iterate_start_lineage_bridge"],
            resolution_template_aliases=["fallback.self_iterate_start_lineage_bridge"],
        )

        self.module.apply_suggestion_resolution_updates([update])
        resolutions = self.module.load_suggestion_resolutions()

        self.assertIn("coverage_key::self_iterate_start_lineage_bridge", resolutions)
        self.assertIn("template_id::fallback.self_iterate_start_lineage_bridge", resolutions)
        self.assertEqual(
            resolutions["coverage_key::self_iterate_start_lineage_bridge"]["coverage_key"],
            "self_iterate_start_contract",
        )
        self.assertEqual(
            resolutions["template_id::fallback.self_iterate_start_lineage_bridge"]["template_id"],
            "fallback.self_iterate_start_contract",
        )

    def test_resolve_record_resolution_accepts_self_iterate_report_decision_contract_alias(self):
        record = {
            "fingerprint": "d79f5864610633e3",
            "headline": "保持兼容增量，统一等待/短路决策契约",
        }
        resolutions = {
            "coverage_key::structured_decision_receipt": {
                "resolution_status": "covered",
                "coverage_key": "structured_decision_receipt",
                "template_id": "fallback.structured_decision_receipt",
                "covered_by": "unit-test",
            }
        }

        resolved = self.module.resolve_record_resolution(record, resolutions)

        self.assertEqual(resolved["resolution_status"], "covered")
        self.assertEqual(resolved["coverage_key"], "structured_decision_receipt")

    def test_resolve_record_resolution_accepts_self_iterate_execute_noop_alias(self):
        record = {
            "fingerprint": "2e9d07d2099d7561",
            "headline": "为成功但零变更的阶段补齐结构化 no-op 原因",
        }
        resolutions = {
            "coverage_key::structured_decision_receipt": {
                "resolution_status": "covered",
                "coverage_key": "structured_decision_receipt",
                "template_id": "fallback.structured_decision_receipt",
                "covered_by": "unit-test",
            }
        }

        resolved = self.module.resolve_record_resolution(record, resolutions)

        self.assertEqual(resolved["resolution_status"], "covered")
        self.assertEqual(resolved["coverage_key"], "structured_decision_receipt")

    def test_resolve_record_resolution_accepts_self_iterate_collect_incremental_summary_alias(self):
        record = {
            "fingerprint": "e4187e43ff9bdb7f",
            "headline": "为 collect 阶段补统一增量摘要与输入水位",
        }
        resolutions = {
            "coverage_key::self_iterate_collect_incremental_summary": {
                "resolution_status": "covered",
                "coverage_key": "self_iterate_collect_incremental_summary",
                "template_id": "fallback.self_iterate_collect_incremental_summary",
                "covered_by": "unit-test",
            }
        }

        resolved = self.module.resolve_record_resolution(record, resolutions)

        self.assertEqual(resolved["resolution_status"], "covered")
        self.assertEqual(resolved["coverage_key"], "self_iterate_collect_incremental_summary")

    def test_resolve_record_resolution_accepts_target_collection_no_change_bridge_alias(self):
        record = {
            "fingerprint": "fp-target-no-change",
            "headline": "统一幂等跳过语义",
            "source_task": "target_collection_intake",
            "evidence": [
                {
                    "message": "目标收集结果已处理过",
                    "context": "{\"handled_ts\": 1773623001986, \"latest_ts\": 1773623001986}",
                }
            ],
        }
        resolutions = {
            "coverage_key::structured_decision_receipt": {
                "resolution_status": "covered",
                "coverage_key": "structured_decision_receipt",
                "template_id": "fallback.structured_decision_receipt",
                "covered_by": "unit-test",
            }
        }

        resolved = self.module.resolve_record_resolution(record, resolutions)

        self.assertEqual(resolved["resolution_status"], "covered")
        self.assertEqual(resolved["coverage_key"], "structured_decision_receipt")

    def test_resolve_record_resolution_accepts_target_collection_no_change_known_fingerprint_alias(self):
        record = {
            "fingerprint": "b0b6e27fef3b9513",
            "headline": "历史 no-change 建议",
        }
        resolutions = {
            "coverage_key::compare_context_contract": {
                "resolution_status": "covered",
                "coverage_key": "compare_context_contract",
                "template_id": "fallback.compare_context_contract",
                "covered_by": "unit-test",
            }
        }

        resolved = self.module.resolve_record_resolution(record, resolutions)

        self.assertEqual(resolved["resolution_status"], "covered")
        self.assertEqual(resolved["coverage_key"], "compare_context_contract")

    def test_finalize_session_mirrors_nested_next_eligible_contract_into_top_level_fields(self):
        session = self.module.create_session("tick", run_id="run-nested", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "tick idle",
                extra_meta={
                    "decision": "noop",
                    "reason_code": "mixed_blockers",
                    "next_eligible_contract": {
                        "next_eligible_at": "2026-03-17T10:05:00+00:00",
                        "scan_cost_ms": 8,
                        "candidate_run_count": 2,
                        "runnable_count": 1,
                        "blocked_reason_counts": {
                            "waiting_approval": 1,
                        },
                        "candidate_counts": {
                            "runnable": 1,
                            "waiting_approval": 1,
                        },
                    },
                },
            )

        finished = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()][-1]["context"]
        self.assertEqual(finished["next_eligible_at"], "2026-03-17T10:05:00+00:00")
        self.assertEqual(finished["scan_cost_ms"], 8)
        self.assertEqual(finished["candidate_run_count"], 2)
        self.assertEqual(finished["runnable_count"], 1)
        self.assertEqual(finished["blocked_reason_counts"], {"waiting_approval": 1})
        self.assertEqual(finished["next_eligible_contract"]["candidate_counts"]["runnable"], 1)

    def test_finalize_session_rehydrates_self_iterate_start_contract_from_top_level_meta(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_start",
            run_id="_self_iterate",
            meta={"repo": "_self_iterate"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "created self-iterate run",
                extra_meta={
                    "snapshot_kind": "self_iterate_start",
                    "run_id": "run-self-iterate-3",
                    "repo": "_self_iterate",
                    "created_run_id": "run-self-iterate-3",
                    "source_repo": "_self_iterate",
                    "start_stage": "SELF_ITERATE_COLLECT",
                    "initial_stage": "SELF_ITERATE_COLLECT",
                    "next_stage_hint": "SELF_ITERATE_COLLECT",
                    "expected_next_stage": "SELF_ITERATE_COLLECT",
                    "entrypoint_mode": "standalone",
                    "trigger_reason": "self_iterate_start",
                    "decision": "handoff",
                    "reason_code": "self_iterate_start_created",
                    "trigger_source": "self_iterate_start",
                    "handoff_token": "run-self-iterate-3",
                    "resume_token": "run-self-iterate-3",
                    "compatibility_mode": "additive_backward_compatible",
                    "idempotency_key": "_self_iterate",
                    "lineage_mode": "bridge",
                    "lineage_bridge_coverage_key": "self_iterate_start_lineage_bridge",
                    "lineage_bridge_template_id": "fallback.self_iterate_start_lineage_bridge",
                },
            )

        finished = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()][-1]["context"]
        self.assertEqual(finished["bridge_kind"], "deterministic_reconcile_lineage_bridge")
        self.assertEqual(finished["canonical_coverage_key"], "self_iterate_start_contract")
        self.assertEqual(finished["canonical_template_id"], "fallback.self_iterate_start_contract")
        self.assertEqual(finished["self_iterate_start_contract"]["created_run_id"], "run-self-iterate-3")
        self.assertEqual(finished["self_iterate_start_contract"]["decision"], "handoff")
        self.assertEqual(finished["self_iterate_start_contract"]["reason_code"], "self_iterate_start_created")
        self.assertEqual(
            finished["self_iterate_start_contract"]["resolution_coverage_aliases"],
            ["self_iterate_start_contract", "self_iterate_start_lineage_bridge"],
        )
        self.assertEqual(
            finished["lineage_bridge_coverage_families"],
            ["self_iterate_start_contract", "self_iterate_start_lineage_bridge"],
        )
        self.assertEqual(
            finished["lineage_bridge_resolution_template_aliases"],
            ["fallback.self_iterate_start_contract", "fallback.self_iterate_start_lineage_bridge"],
        )
        self.assertEqual(
            finished["self_iterate_start_contract"]["lineage_bridge_template_families"],
            ["fallback.self_iterate_start_contract", "fallback.self_iterate_start_lineage_bridge"],
        )
        self.assertEqual(
            finished["self_iterate_start_lineage_bridge"]["coverage_key"],
            "self_iterate_start_lineage_bridge",
        )
        self.assertEqual(
            finished["self_iterate_start_lineage_bridge"]["canonical_coverage_key"],
            "self_iterate_start_contract",
        )
        self.assertEqual(
            finished["self_iterate_start_lineage_bridge"]["lineage_bridge_resolution_coverage_aliases"],
            ["self_iterate_start_contract", "self_iterate_start_lineage_bridge"],
        )

    def test_finalize_session_rehydrates_self_iterate_start_contract_from_generic_bridge_alias(self):
        session = self.module.create_session(
            "vuln_pipeline_self_iterate_start",
            run_id="_self_iterate",
            meta={"repo": "_self_iterate"},
        )

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "created self-iterate run via bridge",
                extra_meta={
                    "snapshot_kind": "self_iterate_start",
                    "bridge": {
                        "coverage_key": "self_iterate_start_lineage_bridge",
                        "template_id": "fallback.self_iterate_start_lineage_bridge",
                        "bridge_kind": "deterministic_reconcile_lineage_bridge",
                        "canonical_coverage_key": "self_iterate_start_contract",
                        "canonical_template_id": "fallback.self_iterate_start_contract",
                        "created_run_id": "run-self-iterate-bridge-finalize",
                        "source_repo": "_self_iterate",
                        "start_stage": "SELF_ITERATE_COLLECT",
                        "entrypoint_mode": "standalone",
                        "trigger_reason": "self_iterate_start",
                        "expected_next_stage": "SELF_ITERATE_COLLECT",
                        "decision": "handoff",
                        "reason_code": "self_iterate_start_created",
                        "trigger_source": "self_iterate_start",
                        "handoff_token": "run-self-iterate-bridge-finalize",
                        "resume_token": "run-self-iterate-bridge-finalize",
                        "compatibility_mode": "additive_backward_compatible",
                        "idempotency_key": "_self_iterate",
                        "source_cursor": "_self_iterate",
                        "handled_cursor": "run-self-iterate-bridge-finalize",
                        "next_poll_hint": "SELF_ITERATE_COLLECT",
                        "blocking_key": "_self_iterate",
                        "lineage_mode": "bridge",
                    },
                },
            )

        finished = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()][-1]["context"]
        self.assertEqual(finished["coverage_key"], "self_iterate_start_contract")
        self.assertEqual(finished["template_id"], "fallback.self_iterate_start_contract")
        self.assertEqual(finished["bridge_kind"], "deterministic_reconcile_lineage_bridge")
        self.assertEqual(finished["lineage_bridge"]["coverage_key"], "self_iterate_start_lineage_bridge")
        self.assertEqual(finished["canonical_coverage_key"], "self_iterate_start_contract")
        self.assertEqual(finished["canonical_template_id"], "fallback.self_iterate_start_contract")
        self.assertEqual(finished["entrypoint_mode"], "standalone")
        self.assertEqual(finished["trigger_reason"], "self_iterate_start")
        self.assertEqual(finished["expected_next_stage"], "SELF_ITERATE_COLLECT")
        self.assertEqual(finished["compatibility_mode"], "additive_backward_compatible")
        self.assertEqual(finished["idempotency_key"], "_self_iterate")
        self.assertEqual(finished["source_cursor"], "_self_iterate")
        self.assertEqual(finished["handled_cursor"], "run-self-iterate-bridge-finalize")
        self.assertEqual(finished["next_poll_hint"], "SELF_ITERATE_COLLECT")
        self.assertEqual(finished["blocking_key"], "_self_iterate")
        self.assertEqual(finished["lineage_mode"], "bridge")
        self.assertEqual(
            finished["self_iterate_start_contract"]["bridge_kind"],
            "deterministic_reconcile_lineage_bridge",
        )
        self.assertEqual(
            finished["self_iterate_start_contract"]["canonical_coverage_key"],
            "self_iterate_start_contract",
        )
        self.assertEqual(
            finished["self_iterate_start_contract"]["canonical_template_id"],
            "fallback.self_iterate_start_contract",
        )
        self.assertEqual(
            finished["lineage"]["bridge"]["coverage_key"],
            "self_iterate_start_lineage_bridge",
        )

    def test_finalize_session_builds_nested_next_eligible_contract_from_top_level_fields(self):
        session = self.module.create_session("tick", run_id="run-top-level", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "tick idle",
                extra_meta={
                    "decision": "noop",
                    "reason_code": "waiting_approval",
                    "candidate_counts": {
                        "runnable": "0",
                        "waiting_approval": "2",
                    },
                    "candidate_run_count": "2",
                    "runnable_count": "0",
                    "blocked_reason_counts": {
                        "waiting_approval": "2",
                    },
                    "scan_cost_ms": "6",
                    "next_check_hint": "2026-03-17T10:06:00+00:00",
                    "wake_contract": {
                        "wake_source": "approval_event",
                        "recommended_sleep_ms": 60000,
                    },
                },
            )

        finished = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()][-1]["context"]
        self.assertEqual(finished["candidate_run_count"], "2")
        self.assertEqual(finished["runnable_count"], "0")
        self.assertEqual(finished["blocked_reason_counts"], {"waiting_approval": "2"})
        self.assertEqual(finished["next_eligible_contract"]["candidate_run_count"], 2)
        self.assertEqual(finished["next_eligible_contract"]["runnable_count"], 0)
        self.assertEqual(finished["next_eligible_contract"]["blocked_reason_counts"], {"waiting_approval": 2})
        self.assertEqual(finished["next_eligible_contract"]["next_eligible_at"], "2026-03-17T10:06:00+00:00")
        self.assertEqual(finished["next_eligible_contract"]["wake_contract"]["wake_source"], "approval_event")

    def test_finalize_session_mirrors_nested_stage_runtime_contract_into_top_level_fields(self):
        session = self.module.create_session("tick", run_id="run-stage-runtime", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "stage runtime mirrored",
                extra_meta={
                    "decision": "handoff",
                    "reason_code": "run_advanced",
                    "stage_runtime_contract": {
                        "attempt_id": "pre_clean-2",
                        "lease_id": "lease-222",
                        "heartbeat_at": "2026-03-17T10:00:21+00:00",
                        "progress_seq": "0",
                        "lease_status": "completed",
                        "completion_token": "pre_clean-finished",
                        "previous_completion_token": "pre_clean-finished",
                    },
                },
            )

        finished = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()][-1]["context"]
        self.assertEqual(finished["attempt_id"], "pre_clean-2")
        self.assertEqual(finished["lease_id"], "lease-222")
        self.assertEqual(finished["heartbeat_at"], "2026-03-17T10:00:21+00:00")
        self.assertEqual(finished["progress_seq"], 0)
        self.assertEqual(finished["lease_status"], "completed")
        self.assertEqual(finished["completion_token"], "pre_clean-finished")
        self.assertEqual(finished["previous_completion_token"], "pre_clean-finished")
        self.assertEqual(finished["coverage_key"], "stage_runtime_diagnostic_contract")
        self.assertEqual(finished["template_id"], "fallback.stage_runtime_diagnostic_contract")
        self.assertIn("stage_runtime_diagnostic_contract", finished["coverage_families"])
        self.assertEqual(finished["stage_runtime_contract"]["progress_seq"], 0)

    def test_build_suggestion_evidence_reads_zero_progress_seq_from_nested_stage_runtime_contract(self):
        evidence = self.module.build_suggestion_evidence(
            [
                {
                    "ts": "2026-03-17T10:00:21+00:00",
                    "level": "info",
                    "message": "session finished",
                    "context": {
                        "stage": "PRE_CLEAN",
                        "stage_runtime_contract": {
                            "attempt_id": "pre_clean-2",
                            "lease_id": "lease-222",
                            "heartbeat_at": "2026-03-17T10:00:21+00:00",
                            "progress_seq": 0,
                            "lease_status": "completed",
                            "completion_token": "pre_clean-finished",
                            "previous_completion_token": "pre_clean-finished",
                        },
                    },
                }
            ]
        )

        self.assertIn("attempt_id=pre_clean-2", evidence[0]["context"])
        self.assertIn("progress_seq=0", evidence[0]["context"])
        self.assertIn("lease_status=completed", evidence[0]["context"])

    def test_build_suggestion_evidence_formats_idle_samples_readably(self):
        evidence = self.module.build_suggestion_evidence(
            [
                {
                    "ts": "2026-03-17T10:00:21+00:00",
                    "level": "info",
                    "message": "session finished",
                    "context": {
                        "reason_code": "mixed_blockers",
                        "representative_runs": [
                            {
                                "run_id": "run-1",
                                "stage": "WAIT_MAIL_APPROVAL",
                                "reason_code": "waiting_approval",
                            }
                        ],
                        "blocking_samples": [
                            {
                                "run_id": "run-1",
                                "stage": "WAIT_MAIL_APPROVAL",
                                "reason_code": "waiting_approval",
                                "summary": "waiting for approval before advancing",
                            }
                        ],
                        "decision_basis": {
                            "decision": "deferred",
                            "reason_code": "mixed_blockers",
                            "compare_key": "waiting_approval",
                            "next_expected_trigger": "retry_timer",
                        },
                    },
                }
            ]
        )

        self.assertIn("representative_runs=[run-1(stage=WAIT_MAIL_APPROVAL, reason=waiting_approval)]", evidence[0]["context"])
        self.assertIn("blocking_samples=[run-1(stage=WAIT_MAIL_APPROVAL, reason=waiting_approval", evidence[0]["context"])
        self.assertIn('"compare_key": "waiting_approval"', evidence[0]["context"])
        self.assertIn('"next_expected_trigger": "retry_timer"', evidence[0]["context"])

    def test_finalize_session_promotes_nested_idle_samples_into_finish_event_and_board_evidence(self):
        session = self.module.create_session("comparison_consumer", run_id="run-9", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "idle nested",
                extra_meta={
                    "decision": "skipped",
                    "reason_code": "already_handled",
                    "compare_key": "artifact:unchanged",
                    "decision_basis": {
                        "representative_runs": [
                            {
                                "run_id": "run-9",
                                "stage": "REPORT",
                                "reason_code": "already_handled",
                            }
                        ]
                    },
                    "next_eligible_contract": {
                        "blocking_samples": [
                            {
                                "run_id": "run-9",
                                "stage": "REPORT",
                                "reason_code": "already_handled",
                                "blocking_key": "artifact:unchanged",
                            }
                        ]
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["representative_runs"][0]["stage"], "REPORT")
        self.assertEqual(finished["blocking_samples"][0]["blocking_key"], "artifact:unchanged")

        feed = self.module.suggestion_feed_path()
        feed_entries = [json.loads(line) for line in feed.read_text(encoding="utf-8").splitlines()]
        record = feed_entries[0]["record"]
        self.assertEqual(record["source_representative_runs"][0]["run_id"], "run-9")
        self.assertEqual(record["source_blocking_samples"][0]["stage"], "REPORT")
        evidence_contexts = [str(item.get("context", "")) for item in record.get("evidence", [])]
        self.assertTrue(
            any("representative_runs=[run-9(stage=REPORT, reason=already_handled)]" in item for item in evidence_contexts)
        )
        self.assertTrue(
            any("blocking_samples=[run-9(stage=REPORT, reason=already_handled" in item for item in evidence_contexts)
        )

        board = self.module.build_suggestion_board(active_time=self.module.now_utc())
        group = board["groups"][0]
        self.assertEqual(group["representative_runs"][0]["run_id"], "run-9")
        self.assertEqual(group["blocking_samples"][0]["blocking_key"], "artifact:unchanged")

    def test_finalize_session_carries_comparison_context_into_finish_event(self):
        session = self.module.create_session("target_collection_intake", run_id="job-1", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "compare contract",
                extra_meta={
                    "decision": "skipped",
                    "reason_code": "already_handled",
                    "trigger_source": "openclaw_cron",
                    "compare_key": "job-1:123:apache/apisix",
                    "compared_values": {
                        "source_latest_ts": 123,
                        "consumer_handled_ts": 200,
                    },
                    "source_latest_ts": 123,
                    "consumer_handled_ts": 200,
                    "delta_ms": -77,
                    "downstream_action": "skip",
                    "next_poll_hint": "await_next_scout_run",
                    "comparison_context": {
                        "compare_key": "job-1:123:apache/apisix",
                        "compared_values": {
                            "source_latest_ts": 123,
                            "consumer_handled_ts": 200,
                        },
                        "source_latest_ts": 123,
                        "consumer_handled_ts": 200,
                        "delta_ms": -77,
                        "downstream_action": "skip",
                        "next_poll_hint": "await_next_scout_run",
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(parsed[-1]["message"], "session finished")
        self.assertEqual(finished["coverage_key"], "compare_context_contract")
        self.assertEqual(finished["template_id"], "fallback.compare_context_contract")
        self.assertIn("compare_context_contract", finished["coverage_families"])
        self.assertIn("structured_decision_receipt", finished["coverage_families"])
        self.assertEqual(finished["compare_key"], "job-1:123:apache/apisix")
        self.assertEqual(
            finished["compared_values"],
            {
                "source_latest_ts": 123,
                "consumer_handled_ts": 200,
            },
        )
        self.assertEqual(finished["source_latest_ts"], 123)
        self.assertEqual(finished["consumer_handled_ts"], 200)
        self.assertEqual(finished["delta_ms"], -77)
        self.assertEqual(finished["downstream_action"], "skip")
        self.assertEqual(finished["next_poll_hint"], "await_next_scout_run")
        self.assertEqual(finished["comparison_context"]["compare_key"], "job-1:123:apache/apisix")
        self.assertEqual(finished["comparison_context"]["delta_ms"], -77)

    def test_finalize_session_mirrors_nested_comparison_context_fields(self):
        session = self.module.create_session("comparison_consumer", run_id="job-2", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "compare contract",
                extra_meta={
                    "decision": "skipped",
                    "reason_code": "already_handled",
                    "comparison_context": {
                        "compare_key": "artifact:unchanged",
                        "compared_values": {
                            "source_cursor": "2026-03-17T01:00:00+00:00",
                            "handled_cursor": "2026-03-17T00:30:00+00:00",
                        },
                        "source_latest_ts": "2026-03-17T01:00:00+00:00",
                        "consumer_handled_ts": "2026-03-17T00:30:00+00:00",
                        "delta_ms": 1800000,
                        "downstream_action": "skip",
                        "next_poll_hint": "await_next_scan",
                    },
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(finished["compare_key"], "artifact:unchanged")
        self.assertEqual(
            finished["compared_values"],
            {
                "source_cursor": "2026-03-17T01:00:00+00:00",
                "handled_cursor": "2026-03-17T00:30:00+00:00",
            },
        )
        self.assertEqual(finished["source_latest_ts"], "2026-03-17T01:00:00+00:00")
        self.assertEqual(finished["consumer_handled_ts"], "2026-03-17T00:30:00+00:00")
        self.assertEqual(finished["delta_ms"], 1800000)
        self.assertEqual(finished["downstream_action"], "skip")
        self.assertEqual(finished["next_poll_hint"], "await_next_scan")
        self.assertEqual(finished["comparison_context"]["compare_key"], "artifact:unchanged")

    def test_finalize_session_carries_tick_run_advanced_receipt_into_finish_event(self):
        session = self.module.create_session("vuln_pipeline_tick", run_id="run-123", meta={"repo": "owner/repo"})

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "tick advanced",
                extra_meta={
                    "decision": "handoff",
                    "reason_code": "run_advanced",
                    "trigger_source": "tick",
                    "handoff_token": "run-123",
                    "source_cursor": "2026-03-17T10:00:00+00:00",
                    "handled_cursor": "run-123",
                    "blocking_key": "run-123",
                    "candidate_run_count": 3,
                    "candidate_counts": {
                        "runnable": 2,
                        "waiting_approval": 1,
                        "backoff": 0,
                        "other_waiting": 0,
                    },
                    "blocked_reason_counts": {
                        "waiting_approval": 1,
                    },
                    "selected_run_id": "run-123",
                    "selected_stage_from": "PRE_CLEAN",
                    "selected_stage_to": "DEPLOY",
                    "attempt_id": "pre_clean-1",
                    "lease_id": "lease-123",
                    "heartbeat_at": "2026-03-17T10:00:21+00:00",
                    "progress_seq": 0,
                    "lease_status": "completed",
                    "completion_token": "pre_clean-finished",
                    "previous_completion_token": "pre_clean-finished",
                    "elapsed_ms": 42,
                    "unselected_candidate_count": 2,
                    "unselected_candidate_counts": {
                        "runnable": 1,
                        "waiting_approval": 1,
                        "backoff": 0,
                        "other_waiting": 0,
                    },
                    "unselected_reason_counts": {
                        "ready_but_not_selected": 1,
                        "waiting_approval": 1,
                    },
                    "unselected_run_id_samples": {
                        "ready_but_not_selected": ["run-456"],
                    },
                    "unselected_reason_summaries": [
                        {
                            "run_id": "run-456",
                            "repo": "owner/other",
                            "stage": "PRE_CLEAN",
                            "status": "queued",
                            "reason_code": "ready_but_not_selected",
                            "summary": "runnable candidate not selected in this tick",
                        }
                    ],
                },
            )

        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(parsed[-1]["message"], "session finished")
        self.assertEqual(finished["candidate_run_count"], 3)
        self.assertEqual(finished["candidate_counts"]["runnable"], 2)
        self.assertEqual(finished["blocked_reason_counts"]["waiting_approval"], 1)
        self.assertEqual(finished["selected_run_id"], "run-123")
        self.assertEqual(finished["selected_stage_from"], "PRE_CLEAN")
        self.assertEqual(finished["selected_stage_to"], "DEPLOY")
        self.assertEqual(finished["attempt_id"], "pre_clean-1")
        self.assertEqual(finished["lease_id"], "lease-123")
        self.assertEqual(finished["heartbeat_at"], "2026-03-17T10:00:21+00:00")
        self.assertEqual(finished["progress_seq"], 0)
        self.assertEqual(finished["lease_status"], "completed")
        self.assertEqual(finished["completion_token"], "pre_clean-finished")
        self.assertEqual(finished["previous_completion_token"], "pre_clean-finished")
        self.assertEqual(finished["coverage_key"], "tick_run_advanced_receipt")
        self.assertEqual(finished["template_id"], "fallback.tick_run_advanced_receipt")
        self.assertIn("tick_run_advanced_receipt", finished["coverage_families"])
        self.assertIn("tick_run_advanced_history_bridge", finished["coverage_families"])
        self.assertIn("build_tick_run_advanced_receipt", finished["capability_coverage_aliases"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", finished["capability_template_aliases"])
        self.assertIn("tick_run_advanced_receipt", finished["resolution_coverage_aliases"])
        self.assertIn("tick_run_advanced_history_bridge", finished["resolution_coverage_aliases"])
        self.assertIn("build_tick_run_advanced_receipt", finished["resolution_coverage_aliases"])
        self.assertIn("fallback.tick_run_advanced_receipt", finished["resolution_template_aliases"])
        self.assertIn("fallback.tick_run_advanced_history_bridge", finished["resolution_template_aliases"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", finished["resolution_template_aliases"])
        self.assertIn("stage_runtime_diagnostic_contract", finished["coverage_families"])
        self.assertEqual(finished["elapsed_ms"], 42)
        self.assertEqual(finished["unselected_candidate_count"], 2)
        self.assertEqual(finished["unselected_candidate_counts"]["runnable"], 1)
        self.assertEqual(finished["unselected_reason_counts"]["ready_but_not_selected"], 1)
        self.assertEqual(finished["unselected_run_id_samples"]["ready_but_not_selected"], ["run-456"])
        self.assertEqual(finished["unselected_reason_summaries"][0]["run_id"], "run-456")
        self.assertEqual(finished["stage_runtime_contract"]["lease_status"], "completed")

    def test_normalize_suggestion_preserves_tick_run_advanced_capability_aliases(self):
        session = self.module.create_session("vuln_pipeline_tick", run_id="run-advanced", meta={"repo": "owner/repo"})
        suggestion = self.module.normalize_suggestion(
            session,
            "vuln_pipeline_tick",
            "run-advanced",
            "ok",
            {
                "reason_code": "run_advanced",
                "selected_run_id": "run-advanced",
                "selected_stage_from": "PRE_CLEAN",
                "selected_stage_to": "DEPLOY",
                "candidate_counts": {"runnable": 1},
                "attempt_id": "pre_clean-1",
                "lease_id": "lease-123",
                "progress_seq": 0,
                "completion_token": "pre_clean-finished",
                "elapsed_ms": 42,
                "unselected_reason_counts": {},
                "capability_coverage_aliases": ["build_tick_run_advanced_receipt"],
                "capability_template_aliases": ["fallback.build_tick_run_advanced_receipt"],
            },
            self.module.load_recent_events(session),
            {
                "headline": "显式输出 tick success capability",
                "suggestion": "保留 builder capability alias 以桥接历史 tick success 建议。",
                "rationale": "deterministic reconcile 需要 capability-only 记录也能收敛。",
                "source": "test",
                "category": "handoff_quality",
                "scope": "适用于 tick 推进回执。",
                "not_applicable_when": "不适用于非 tick handoff。",
                "expected_gain": "减少 legacy 建议残留。",
                "aggressiveness": "medium",
                "confidence": "high",
            },
        )

        self.assertEqual(suggestion["coverage_key"], "tick_run_advanced_receipt")
        self.assertEqual(suggestion["template_id"], "fallback.tick_run_advanced_receipt")
        self.assertIn("build_tick_run_advanced_receipt", suggestion["capability_coverage_aliases"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", suggestion["capability_template_aliases"])
        self.assertIn("build_tick_run_advanced_receipt", suggestion["resolution_coverage_keys"])
        self.assertIn("fallback.build_tick_run_advanced_receipt", suggestion["resolution_template_ids"])

    def test_codex_suggestion_skips_self_iterate_runtime_tasks(self):
        with mock.patch.object(self.module.subprocess, "run") as subproc_run:
            suggestion = self.module.codex_suggestion(
                "vuln_pipeline_self_iterate_analyze",
                "ok",
                {"snapshot_kind": "self_iterate_analysis"},
                [],
            )

        self.assertIsNone(suggestion)
        subproc_run.assert_not_called()

    def test_codex_suggestion_skips_vuln_pipeline_tick(self):
        with mock.patch.object(self.module.subprocess, "run") as subproc_run:
            suggestion = self.module.codex_suggestion(
                "vuln_pipeline_tick",
                "ok",
                {},
                [],
            )

        self.assertIsNone(suggestion)
        subproc_run.assert_not_called()

    def test_fallback_self_iterate_suggestion_mentions_review_artifact(self):
        suggestion = self.module.fallback_suggestion(
            "watchdog",
            "failed",
            [
                {
                    "message": "SELF_ITERATE_ANALYZE failed",
                    "context": {"stage": "SELF_ITERATE_ANALYZE"},
                }
            ],
        )

        self.assertEqual(suggestion["headline"], "自我迭代阶段固定读取流水线代码与建议账本")
        self.assertIn("self_iterate_review.json", suggestion["rationale"])
        self.assertEqual(suggestion["coverage_key"], "self_iterate_review_evidence_bundle")
        self.assertEqual(suggestion["template_id"], "fallback.self_iterate_review_evidence_bundle")

    def test_fallback_self_iterate_reconcile_suggestion_mentions_deterministic_stage(self):
        suggestion = self.module.fallback_suggestion(
            "watchdog",
            "failed",
            [
                {
                    "message": "SELF_ITERATE_RECONCILE waiting for board flush",
                    "context": {"stage": "SELF_ITERATE_RECONCILE"},
                }
            ],
        )

        self.assertEqual(suggestion["headline"], "在 REVIEW 后前置确定性覆盖收敛阶段")
        self.assertIn("capability_flags", suggestion["suggestion"])
        self.assertIn("卡住", suggestion["rationale"])
        self.assertEqual(suggestion["coverage_key"], "self_iterate_deterministic_reconcile_stage")
        self.assertEqual(suggestion["template_id"], "fallback.self_iterate_deterministic_reconcile_stage")

    def test_prune_old_logs_removes_expired_files(self):
        root = Path(os.environ["OPENCLAW_RUNTIME_LOG_ROOT"])
        root.mkdir(parents=True, exist_ok=True)
        old_file = root / "old.jsonl"
        old_file.write_text("x\n", encoding="utf-8")
        old_time = self.module.now_utc().timestamp() - (self.module.RETENTION_DAYS + 2) * 86400
        os.utime(old_file, (old_time, old_time))

        self.module.prune_old_logs()

        self.assertFalse(old_file.exists())

    def test_prune_old_logs_caps_recent_board_snapshots(self):
        root = Path(os.environ["OPENCLAW_RUNTIME_LOG_ROOT"]) / "_boards" / "2026" / "04"
        root.mkdir(parents=True, exist_ok=True)
        keep_latest = self.module.SPECIAL_LOG_FILE_LIMITS["_boards"]
        created = []
        base_ts = self.module.now_utc().timestamp()
        for index in range(keep_latest + 3):
            path = root / f"suggestion-board-{index:02d}.json"
            path.write_text(f"{index}\n", encoding="utf-8")
            ts = base_ts - index
            os.utime(path, (ts, ts))
            created.append(path)

        self.module.prune_old_logs()

        remaining = sorted(root.glob("*.json"))
        self.assertEqual(len(remaining), keep_latest)
        self.assertTrue(created[0].exists())
        self.assertTrue(created[keep_latest - 1].exists())
        self.assertFalse(created[-1].exists())

    def test_build_suggestion_board_groups_duplicates(self):
        session_a = self.module.create_session("watchdog", run_id="run-a", meta={"repo": "owner/repo", "stage": "REPORT"})
        session_b = self.module.create_session("watchdog", run_id="run-b", meta={"repo": "owner/repo", "stage": "REPORT"})
        suggestion = {
            "headline": "统一失败判因字段",
            "suggestion": "在失败后统一输出输入问题、目标问题、流水线问题三类判因字段，减少后续重复猜测。",
            "rationale": "这能让后续自愈和人工复盘都直接复用同一份结构化判断。",
            "source": "test",
            "category": "accuracy",
            "scope": "适用于 watchdog 失败判因阶段。",
            "not_applicable_when": "当根因已经由目标项目明确暴露时，不必重复包装。",
            "expected_gain": "减少误回退与重复分析。",
            "aggressiveness": "medium",
            "confidence": "high",
        }
        normalized_a = self.module.normalize_suggestion(
            session_a,
            "watchdog",
            "run-a",
            "failed",
            {"repo": "owner/repo", "stage": "REPORT"},
            self.module.load_recent_events(session_a),
            suggestion,
        )
        normalized_b = self.module.normalize_suggestion(
            session_b,
            "watchdog",
            "run-b",
            "failed",
            {"repo": "owner/repo", "stage": "REPORT"},
            self.module.load_recent_events(session_b),
            suggestion,
        )
        self.module.append_suggestion(session_a, "failed", normalized_a)
        self.module.append_suggestion(session_b, "failed", normalized_b)

        board = self.module.build_suggestion_board(window_days=30)

        self.assertEqual(board["suggestion_count"], 2)
        self.assertEqual(board["group_count"], 1)
        self.assertEqual(board["groups"][0]["occurrences"], 2)
        self.assertEqual(board["groups"][0]["category"], "accuracy")
        board_path = self.module.write_suggestion_board(window_days=30)
        self.assertTrue(board_path.exists())

    def test_build_suggestion_board_preserves_latest_codex_failure_envelope_fields(self):
        session = self.module.create_session("watchdog", run_id="run-envelope", meta={"repo": "owner/repo", "stage": "REPORT"})
        suggestion = self.module.normalize_suggestion(
            session,
            "watchdog",
            "run-envelope",
            "failed",
            {
                "repo": "owner/repo",
                "stage": "REPORT",
                "reason_code": "codex_exec_timeout",
                "failure_class": "timeout",
                "timeout_seconds": 600,
                "exit_code": 0,
                "last_message_present": False,
                "json_valid": False,
                "codex_model": "gpt-5",
                "stdout_tail": "stdout tail",
                "stderr_tail": "stderr tail",
            },
            self.module.load_recent_events(session),
            {
                "headline": "统一 codex 失败判因字段",
                "suggestion": "让 board 直接保留 codex 失败 envelope 方便下游消费。",
                "rationale": "这样 top_open 不需要再回查原始 suggestion feed。",
                "source": "test",
                "category": "accuracy",
            },
        )
        self.module.append_suggestion(session, "failed", suggestion)

        board = self.module.build_suggestion_board(window_days=30)
        group = board["groups"][0]

        self.assertEqual(group["failure_class"], "timeout")
        self.assertEqual(group["reason_code"], "codex_exec_timeout")
        self.assertEqual(group["timeout_seconds"], 600)
        self.assertEqual(group["codex_model"], "gpt-5")
        summary = self.module.summarize_suggestion_board(board)
        self.assertEqual(summary["top_open"][0]["failure_class"], "timeout")
        self.assertEqual(summary["top_open"][0]["reason_code"], "codex_exec_timeout")

    def test_build_suggestion_board_preserves_latest_idle_envelope_fields(self):
        suggestion = {
            "fingerprint": "idle-envelope-fp",
            "headline": "统一 idle envelope",
            "suggestion": "让空转和跳过共用 idle envelope。",
            "category": "handoff_quality",
            "scope": "tick",
            "not_applicable_when": "",
            "expected_gain": "",
            "coverage_key": "",
            "template_id": "",
            "source_task": "vuln_pipeline_tick",
            "source_run_id": "run-idle",
            "source_stage": "",
            "source_status": "ok",
            "source_repo": "owner/repo",
            "source_reason_code": "mixed_blockers",
            "source_compare_key": "waiting_approval",
            "source_input_watermark": "2026-03-17T10:00:00+00:00",
            "source_handled_watermark": "2026-03-17T10:00:01+00:00",
            "source_next_expected_trigger": "retry_timer",
            "source_representative_runs": [
                {"run_id": "run-1", "stage": "WAIT_MAIL_APPROVAL", "reason_code": "waiting_approval"}
            ],
            "source_blocking_samples": [
                {"run_id": "run-1", "stage": "WAIT_MAIL_APPROVAL", "reason_code": "waiting_approval"}
            ],
            "source_decision_basis": {
                "decision": "deferred",
                "reason_code": "mixed_blockers",
                "compare_key": "waiting_approval",
            },
            "source_failure_class": "",
            "source_timeout_seconds": None,
            "source_exit_code": None,
            "source_last_message_present": False,
            "source_json_valid": False,
            "source_codex_model": "",
            "source_stdout_tail": "",
            "source_stderr_tail": "",
            "session_path": "session.jsonl",
            "evidence": [],
        }
        feed = self.module.suggestion_feed_path()
        feed.parent.mkdir(parents=True, exist_ok=True)
        feed.write_text(
            json.dumps({"ts": "2026-03-17T10:00:02+00:00", "fingerprint": suggestion["fingerprint"], "record": suggestion}, ensure_ascii=False)
            + "\n",
            encoding="utf-8",
        )

        board = self.module.build_suggestion_board(window_days=30)
        group = board["groups"][0]
        self.assertEqual(group["compare_key"], "waiting_approval")
        self.assertEqual(group["input_watermark"], "2026-03-17T10:00:00+00:00")
        self.assertEqual(group["handled_watermark"], "2026-03-17T10:00:01+00:00")
        self.assertEqual(group["next_expected_trigger"], "retry_timer")
        self.assertEqual(group["representative_runs"][0]["run_id"], "run-1")
        self.assertEqual(group["blocking_samples"][0]["reason_code"], "waiting_approval")
        self.assertEqual(group["decision_basis"]["compare_key"], "waiting_approval")
        summary = self.module.summarize_suggestion_board(board)
        self.assertEqual(summary["top_open"][0]["compare_key"], "waiting_approval")
        self.assertEqual(summary["top_open"][0]["next_expected_trigger"], "retry_timer")

    def test_append_suggestion_refreshes_board_file(self):
        session = self.module.create_session("watchdog", run_id="run-a", meta={"repo": "owner/repo", "stage": "REPORT"})
        suggestion = self.module.normalize_suggestion(
            session,
            "watchdog",
            "run-a",
            "failed",
            {"repo": "owner/repo", "stage": "REPORT"},
            self.module.load_recent_events(session),
            {
                "headline": "统一失败判因字段",
                "suggestion": "统一失败判因字段。",
                "rationale": "减少重复猜测。",
                "source": "test",
                "category": "accuracy",
            },
        )
        self.module.append_suggestion(session, "failed", suggestion)

        board_dir = self.module.suggestion_board_dir()
        boards = sorted(board_dir.glob("suggestion-board-*.json"))
        self.assertTrue(boards)
        latest = json.loads(boards[-1].read_text(encoding="utf-8"))
        self.assertEqual(latest["group_count"], 1)
        self.assertEqual(latest["groups"][0]["fingerprint"], suggestion["fingerprint"])

    def test_build_suggestion_board_marks_low_signal_fallback_groups(self):
        session_a = self.module.create_session("tick", run_id="run-a", meta={"repo": "owner/repo"})
        session_b = self.module.create_session("tick", run_id="run-b", meta={"repo": "owner/repo"})

        low_signal = self.module.normalize_suggestion(
            session_a,
            "tick",
            "run-a",
            "ok",
            {"repo": "owner/repo"},
            self.module.load_recent_events(session_a),
            self.module.fallback_suggestion("tick", "ok", []),
        )
        high_signal = self.module.normalize_suggestion(
            session_b,
            "tick",
            "run-b",
            "ok",
            {"repo": "owner/repo"},
            self.module.load_recent_events(session_b),
            {
                "headline": "空转轮次统一判因",
                "suggestion": "把 no-op 轮次统一输出 reason_code、candidate_counts 和 next_check_hint。",
                "rationale": "这样下游能直接区分正常空转与真实卡住。",
                "source": "codex",
                "category": "handoff_quality",
            },
        )

        self.module.append_suggestion(session_a, "ok", low_signal)
        self.module.append_suggestion(session_b, "ok", high_signal)

        board = self.module.build_suggestion_board(window_days=30)

        self.assertEqual(board["group_count"], 2)
        self.assertEqual(board["actionable_group_count"], 1)
        self.assertEqual(board["low_signal_group_count"], 1)
        actionable = {item["headline"]: item["actionable"] for item in board["groups"]}
        self.assertFalse(actionable["保留当前主流程，继续压缩重复判断"])
        self.assertTrue(actionable["空转轮次统一判因"])

    def test_mark_suggestion_resolution_updates_board_coverage(self):
        session = self.module.create_session("tick", run_id="run-a", meta={"repo": "owner/repo"})
        suggestion = self.module.normalize_suggestion(
            session,
            "tick",
            "run-a",
            "ok",
            {"repo": "owner/repo"},
            self.module.load_recent_events(session),
            {
                "headline": "空转轮次统一判因",
                "suggestion": "把 no-op 轮次统一输出 reason_code、candidate_counts 和 next_check_hint。",
                "rationale": "这样下游能直接区分正常空转与真实卡住。",
                "source": "codex",
                "category": "handoff_quality",
            },
        )
        self.module.append_suggestion(session, "ok", suggestion)

        self.module.mark_suggestion_resolution(
            suggestion["fingerprint"],
            resolution_status="covered",
            covered_by="scripts/vuln_pipeline.py",
            notes="implemented",
            actor="test",
            implemented_features=["structured tick no-op reason summary"],
            compatibility_notes="backward compatible additive update",
        )

        board = self.module.build_suggestion_board(window_days=30)
        self.assertEqual(board["covered_group_count"], 1)
        self.assertEqual(board["open_group_count"], 0)
        group = board["groups"][0]
        self.assertEqual(group["resolution_status"], "covered")
        self.assertEqual(group["covered_by"], "scripts/vuln_pipeline.py")
        self.assertEqual(group["implemented_features"], ["structured tick no-op reason summary"])
        self.assertEqual(group["compatibility_notes"], "backward compatible additive update")

    def test_resolution_by_coverage_key_closes_same_template_fingerprint_family(self):
        suggestion_seed = self.module.fallback_suggestion(
            "task_watchdog",
            "ok",
            [
                {"message": "watchdog repair candidate order"},
                {"message": "watchdog deprioritized older failed run"},
            ],
        )
        session_report = self.module.create_session("task_watchdog", run_id="run-report", meta={"repo": "owner/repo", "stage": "REPORT"})
        session_verify = self.module.create_session("task_watchdog", run_id="run-verify", meta={"repo": "owner/repo", "stage": "VERIFY"})
        report = self.module.normalize_suggestion(
            session_report,
            "task_watchdog",
            "run-report",
            "ok",
            {"repo": "owner/repo", "stage": "REPORT"},
            self.module.load_recent_events(session_report),
            suggestion_seed,
        )
        verify = self.module.normalize_suggestion(
            session_verify,
            "task_watchdog",
            "run-verify",
            "ok",
            {"repo": "owner/repo", "stage": "VERIFY"},
            self.module.load_recent_events(session_verify),
            suggestion_seed,
        )
        self.assertNotEqual(report["fingerprint"], verify["fingerprint"])
        self.assertEqual(report["coverage_key"], "watchdog_candidate_priority_policy")
        self.assertEqual(report["template_id"], "fallback.watchdog_candidate_priority_policy")
        self.module.append_suggestion(session_report, "ok", report)
        self.module.append_suggestion(session_verify, "ok", verify)

        self.module.apply_suggestion_resolution_updates(
            [
                self.module.build_resolution_update(
                    report["fingerprint"],
                    resolution_status="covered",
                    covered_by="scripts/vuln_pipeline.py",
                    notes="covered by stable coverage key",
                    actor="test",
                    implemented_features=["watchdog candidate priority policy"],
                    compatibility_notes="backward compatible additive update",
                    coverage_key=report["coverage_key"],
                    template_id=report["template_id"],
                )
            ]
        )

        board = self.module.build_suggestion_board(window_days=30)
        targets = [item for item in board["groups"] if item["coverage_key"] == report["coverage_key"]]
        self.assertEqual(len(targets), 2)
        self.assertTrue(all(item["resolution_status"] == "covered" for item in targets))
        self.assertTrue(all(item["covered_by"] == "scripts/vuln_pipeline.py" for item in targets))

        session_plan = self.module.create_session("task_watchdog", run_id="run-plan", meta={"repo": "owner/repo", "stage": "PLAN"})
        plan = self.module.normalize_suggestion(
            session_plan,
            "task_watchdog",
            "run-plan",
            "ok",
            {"repo": "owner/repo", "stage": "PLAN"},
            self.module.load_recent_events(session_plan),
            suggestion_seed,
        )
        self.module.append_suggestion(session_plan, "ok", plan)

        refreshed = self.module.build_suggestion_board(window_days=30)
        latest = next(item for item in refreshed["groups"] if item["fingerprint"] == plan["fingerprint"])
        self.assertEqual(latest["resolution_status"], "covered")
        self.assertEqual(latest["template_id"], "fallback.watchdog_candidate_priority_policy")

    def test_resolution_related_fingerprints_close_legacy_open_family_without_keys(self):
        session_report = self.module.create_session("task_watchdog", run_id="legacy-report", meta={"repo": "owner/repo", "stage": "REPORT"})
        session_verify = self.module.create_session("task_watchdog", run_id="legacy-verify", meta={"repo": "owner/repo", "stage": "VERIFY"})
        legacy_payload = {
            "headline": "watchdog 先处理最新失败并下调同 repo 旧失败优先级",
            "suggestion": "把 watchdog 的 repair 候选排序固定成最新失败优先，并把同 repo 的旧失败 run 显式降权记录下来，避免旧失败抢占新失败的自愈窗口。",
            "rationale": "legacy fallback entries may not carry template metadata yet.",
            "source": "fallback",
            "category": "accuracy",
        }
        report = self.module.normalize_suggestion(
            session_report,
            "task_watchdog",
            "legacy-report",
            "ok",
            {"repo": "owner/repo", "stage": "REPORT"},
            self.module.load_recent_events(session_report),
            legacy_payload,
        )
        verify = self.module.normalize_suggestion(
            session_verify,
            "task_watchdog",
            "legacy-verify",
            "ok",
            {"repo": "owner/repo", "stage": "VERIFY"},
            self.module.load_recent_events(session_verify),
            legacy_payload,
        )
        report.pop("coverage_key", None)
        report.pop("template_id", None)
        verify.pop("coverage_key", None)
        verify.pop("template_id", None)
        self.module.append_suggestion(session_report, "ok", report)
        self.module.append_suggestion(session_verify, "ok", verify)

        self.module.apply_suggestion_resolution_updates(
            [
                self.module.build_resolution_update(
                    report["fingerprint"],
                    resolution_status="covered",
                    covered_by="scripts/vuln_pipeline.py",
                    notes="covered via stable fallback family metadata",
                    actor="test",
                    implemented_features=["watchdog candidate priority policy"],
                    compatibility_notes="backward compatible additive update",
                    coverage_key="watchdog_candidate_priority_policy",
                    template_id="fallback.watchdog_candidate_priority_policy",
                    related_fingerprints=[report["fingerprint"], verify["fingerprint"]],
                )
            ]
        )

        board = self.module.build_suggestion_board(window_days=30)
        targets = [
            item
            for item in board["groups"]
            if item["fingerprint"] in {report["fingerprint"], verify["fingerprint"]}
        ]
        self.assertEqual(len(targets), 2)
        self.assertTrue(all(item["resolution_status"] == "covered" for item in targets))
        self.assertTrue(all(item["covered_by"] == "scripts/vuln_pipeline.py" for item in targets))

    def test_resolution_by_canonical_primary_family_closes_legacy_compare_records_without_template_fields(self):
        session_report = self.module.create_session(
            "target_collection_intake",
            run_id="legacy-compare-report",
            meta={"repo": "owner/repo", "stage": "REPORT"},
        )
        session_verify = self.module.create_session(
            "target_collection_intake",
            run_id="legacy-compare-verify",
            meta={"repo": "owner/repo", "stage": "VERIFY"},
        )
        compare_payload = {
            "headline": "保持当前主流程，继续压缩重复判断",
            "suggestion": "noop/skip 路径统一输出 compare context contract。",
            "rationale": "让下游能稳定读取 compare_key/source_latest_ts/consumer_handled_ts。",
            "source": "fallback",
            "category": "accuracy",
        }
        report = self.module.normalize_suggestion(
            session_report,
            "target_collection_intake",
            "legacy-compare-report",
            "ok",
            {
                "repo": "owner/repo",
                "stage": "REPORT",
                "decision": "skipped",
                "reason_code": "already_handled",
                "trigger_source": "openclaw_cron",
                "compare_key": "job-1:123:apache/apisix",
                "compared_values": {
                    "source_latest_ts": 123,
                    "consumer_handled_ts": 200,
                },
                "source_latest_ts": 123,
                "consumer_handled_ts": 200,
                "delta_ms": -77,
                "downstream_action": "skip",
                "next_poll_hint": "await_next_scout_run",
            },
            self.module.load_recent_events(session_report),
            compare_payload,
        )
        verify = self.module.normalize_suggestion(
            session_verify,
            "target_collection_intake",
            "legacy-compare-verify",
            "ok",
            {
                "repo": "owner/repo",
                "stage": "VERIFY",
                "decision": "skipped",
                "reason_code": "already_handled",
                "trigger_source": "openclaw_cron",
                "compare_key": "job-1:123:apache/apisix",
                "compared_values": {
                    "source_latest_ts": 123,
                    "consumer_handled_ts": 200,
                },
                "source_latest_ts": 123,
                "consumer_handled_ts": 200,
                "delta_ms": -77,
                "downstream_action": "skip",
                "next_poll_hint": "await_next_scout_run",
            },
            self.module.load_recent_events(session_verify),
            compare_payload,
        )
        report.pop("coverage_key", None)
        report.pop("template_id", None)
        report.pop("coverage_families", None)
        report.pop("template_families", None)
        verify.pop("coverage_key", None)
        verify.pop("template_id", None)
        verify.pop("coverage_families", None)
        verify.pop("template_families", None)
        self.module.append_suggestion(session_report, "ok", report)
        self.module.append_suggestion(session_verify, "ok", verify)

        self.module.apply_suggestion_resolution_updates(
            [
                self.module.build_resolution_update(
                    resolution_status="covered",
                    covered_by="scripts/vuln_pipeline.py",
                    notes="covered via canonical compare family",
                    actor="test",
                    implemented_features=["canonical compare family"],
                    compatibility_notes="backward compatible additive update",
                    coverage_key="compare_context_contract",
                    template_id="fallback.compare_context_contract",
                )
            ]
        )

        board = self.module.build_suggestion_board(window_days=30)
        targets = [
            item
            for item in board["groups"]
            if item["fingerprint"] in {report["fingerprint"], verify["fingerprint"]}
        ]
        self.assertEqual(len(targets), 2)
        self.assertTrue(all(item["coverage_key"] == "compare_context_contract" for item in targets))
        self.assertTrue(all(item["resolution_status"] == "covered" for item in targets))
        self.assertTrue(all(item["covered_by"] == "scripts/vuln_pipeline.py" for item in targets))

    def test_finalize_session_coverage_key_alias_closes_legacy_self_iterate_review_bundle(self):
        legacy_session = self.module.create_session(
            "vuln_pipeline_self_iterate_analyze",
            run_id="legacy-evidence",
            meta={"repo": "_self_iterate", "stage": "SELF_ITERATE_ANALYZE"},
        )
        legacy_seed = self.module.fallback_suggestion(
            "watchdog",
            "failed",
            [
                {
                    "message": "SELF_ITERATE_ANALYZE failed",
                    "context": {"stage": "SELF_ITERATE_ANALYZE"},
                }
            ],
        )
        legacy = self.module.normalize_suggestion(
            legacy_session,
            "vuln_pipeline_self_iterate_analyze",
            "legacy-evidence",
            "ok",
            {"repo": "_self_iterate", "stage": "SELF_ITERATE_ANALYZE"},
            self.module.load_recent_events(legacy_session),
            legacy_seed,
        )
        legacy["fingerprint"] = "ab31ed9dd1a111de"
        legacy.pop("coverage_key", None)
        legacy.pop("template_id", None)
        self.module.append_suggestion(legacy_session, "ok", legacy)

        finalize_session = self.module.create_session(
            "vuln_pipeline_self_iterate_reconcile",
            run_id="covered-evidence",
            meta={"repo": "_self_iterate", "stage": "SELF_ITERATE_RECONCILE"},
        )
        self.module.finalize_session(
            finalize_session,
            "ok",
            "covered review evidence bundle",
            {
                "covered_suggestion_coverage_keys": ["self_iterate_review_evidence_bundle"],
                "covered_suggestion_template_ids": ["fallback.self_iterate_review_evidence_bundle"],
                "covered_by": "scripts/vuln_pipeline.py::self_iterate_reconcile",
                "covered_notes": "covered via explicit legacy alias mapping",
                "covered_actor": "test",
                "implemented_features": ["self-iterate review evidence bundle"],
                "compatibility_notes": "additive backward-compatible update",
            },
        )

        board = self.module.build_suggestion_board(window_days=30)
        target = next(item for item in board["groups"] if item["fingerprint"] == legacy["fingerprint"])
        self.assertEqual(target["coverage_key"], "self_iterate_review_evidence_bundle")
        self.assertEqual(target["template_id"], "fallback.self_iterate_review_evidence_bundle")
        self.assertEqual(target["resolution_status"], "covered")
        self.assertEqual(target["covered_by"], "scripts/vuln_pipeline.py::self_iterate_reconcile")

    def test_finalize_session_can_auto_mark_covered_suggestions_from_meta(self):
        session = self.module.create_session("tick", run_id="run-a", meta={"repo": "owner/repo"})
        manual = self.module.normalize_suggestion(
            session,
            "tick",
            "run-a",
            "ok",
            {"repo": "owner/repo"},
            self.module.load_recent_events(session),
            {
                "headline": "空转轮次统一判因",
                "suggestion": "把 no-op 轮次统一输出 reason_code、candidate_counts 和 next_check_hint。",
                "rationale": "这样下游能直接区分正常空转与真实卡住。",
                "source": "codex",
                "category": "handoff_quality",
            },
        )
        self.module.append_suggestion(session, "ok", manual)

        with mock.patch.object(self.module, "codex_suggestion", return_value=None):
            self.module.finalize_session(
                session,
                "ok",
                "done",
                extra_meta={
                    "covered_suggestion_fingerprints": [manual["fingerprint"]],
                    "covered_by": "scripts/vuln_pipeline.py",
                    "covered_notes": "implemented automatically",
                    "covered_actor": "test",
                    "implemented_features": ["structured tick no-op reason summary"],
                    "compatibility_notes": "backward compatible additive update",
                },
            )

        board = self.module.build_suggestion_board(window_days=30)
        target = next(item for item in board["groups"] if item["fingerprint"] == manual["fingerprint"])
        self.assertEqual(target["resolution_status"], "covered")
        self.assertEqual(target["covered_by"], "scripts/vuln_pipeline.py")
        self.assertEqual(target["implemented_features"], ["structured tick no-op reason summary"])
        briefs = sorted((self.tmp / "state" / "runtime_logs" / "_briefs").rglob("suggestion-brief-*.md"))
        self.assertTrue(briefs)
        content = briefs[-1].read_text(encoding="utf-8")
        self.assertIn("structured tick no-op reason summary", content)
        self.assertIn("backward compatible additive update", content)

    def test_fallback_suggestion_surfaces_watchdog_candidate_priority_issue(self):
        suggestion = self.module.fallback_suggestion(
            "task_watchdog",
            "ok",
            [
                {"message": "watchdog repair candidate order"},
                {"message": "watchdog deprioritized older failed run"},
                {"message": "最新失败优先，同 repo 旧失败降权"},
            ],
        )

        self.assertEqual(suggestion["headline"], "watchdog 先处理最新失败并下调同 repo 旧失败优先级")
        self.assertEqual(suggestion["category"], "accuracy")

    def test_fallback_suggestion_surfaces_watchdog_ledger_inconsistency(self):
        suggestion = self.module.fallback_suggestion(
            "task_watchdog",
            "ok",
            [
                {"message": "watchdog repair ledger inconsistency detected"},
                {"message": "pipeline_repairs 聚合账本落后于最新 repair 结果"},
            ],
        )

        self.assertEqual(suggestion["headline"], "修复成功后强制刷写 watchdog 聚合账本")
        self.assertEqual(suggestion["category"], "handoff_quality")

    def test_fallback_suggestion_surfaces_codex_base_url_gap(self):
        suggestion = self.module.fallback_suggestion(
            "self_iterate",
            "failed",
            [
                {"message": "self-iterate analyze codex unavailable", "context": {"reason_code": "codex_base_url_missing"}},
                {"message": "missing codex_base_url/OPENAI_BASE_URL"},
            ],
        )

        self.assertEqual(suggestion["headline"], "为 codex 执行链路固定校验并继承 base_url")
        self.assertEqual(suggestion["category"], "handoff_quality")

    def test_fallback_suggestion_surfaces_codex_exec_timeout(self):
        suggestion = self.module.fallback_suggestion(
            "task_watchdog",
            "failed",
            [
                {"message": "watchdog dynamic repair stalled", "context": {"reason_code": "codex_exec_timeout"}},
                {"message": "watchdog repair exec timed out after 1800s"},
            ],
        )

        self.assertEqual(suggestion["headline"], "把 codex 超时和普通失败分开判因")
        self.assertEqual(suggestion["category"], "throughput")

    def test_fallback_suggestion_uses_structured_codex_failure_signal(self):
        suggestion = self.module.fallback_suggestion(
            "task_watchdog",
            "failed",
            [],
            {"codex_failure_envelope": {"failure_class": "timeout", "timeout_seconds": 1800}},
        )

        self.assertEqual(suggestion["headline"], "把 codex 超时和普通失败分开判因")
        self.assertEqual(suggestion["category"], "throughput")


if __name__ == "__main__":
    unittest.main()
