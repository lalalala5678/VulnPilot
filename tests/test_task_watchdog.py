import datetime as dt
import importlib.util
import json
import os
import plistlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

raise unittest.SkipTest(
    "legacy task_watchdog tests target the pre-retirement watchdog implementation; "
    "the public release keeps only the retired compatibility entrypoint"
)

ROOT = Path(__file__).resolve().parents[1]


def load_task_watchdog_module():
    spec = importlib.util.spec_from_file_location("task_watchdog_under_test", ROOT / "scripts" / "task_watchdog.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class TaskWatchdogTests(unittest.TestCase):
    def setUp(self):
        self.module = load_task_watchdog_module()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        os.environ["OPENCLAW_WORKSPACE"] = str(self.tmp)
        os.environ["OPENCLAW_RUNTIME_LOG_ROOT"] = str(self.tmp / "state" / "runtime_logs")
        os.environ["OPENCLAW_DISABLE_CODEX_SUGGESTIONS"] = "1"
        self.module.WORKSPACE = self.tmp
        self.module.SCRIPTS_DIR = self.tmp / "scripts"
        self.module.STATE_DIR = self.tmp / "state" / "watchdog"
        self.module.STATE_DIR.mkdir(parents=True, exist_ok=True)
        self.module.LOCK_FILE = self.module.STATE_DIR / ".lock"
        self.module.FAILURE_STATE_FILE = self.module.STATE_DIR / "failure_streaks.json"
        self.module.WATCHDOG_MEMORY_FILE = self.module.STATE_DIR / "watchdog_memory.json"
        self.module.PIPELINE_STATE_FILE = self.tmp / "state" / "vuln_pipeline" / "state.json"
        self.module.PIPELINE_REPAIR_STATE_FILE = self.module.STATE_DIR / "pipeline_repairs.json"
        self.write_tick_heartbeat(
            {
                "ok": True,
                "status": "running",
                "started_at": "2026-03-22T03:50:00+00:00",
                "heartbeat_at": "2026-03-22T03:59:30+00:00",
            }
        )

    def tearDown(self):
        os.environ.pop("OPENCLAW_WORKSPACE", None)
        os.environ.pop("OPENCLAW_RUNTIME_LOG_ROOT", None)
        os.environ.pop("OPENCLAW_DISABLE_CODEX_SUGGESTIONS", None)
        self.tmpdir.cleanup()

    def write_pipeline_state(self, payload):
        path = self.module.PIPELINE_STATE_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def write_tick_heartbeat(self, payload):
        path = self.tmp / "state" / "vuln_pipeline" / "tick_heartbeat.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        self.module.TICK_HEARTBEAT = path
        return path

    def write_tick_runtime_session(self, name, events):
        path = self.tmp / "state" / "runtime_logs" / "vuln_pipeline_tick" / "2026" / "03" / f"{name}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        content = "\n".join(json.dumps(item, ensure_ascii=False) for item in events) + "\n"
        path.write_text(content, encoding="utf-8")
        return path

    def build_stale_market_submission_run(self, run_id="run-logstash-stale-market-stage"):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        summary_path = run_dir / "notion_sync_summary.json"
        summary_path.write_text(
            json.dumps(
                {
                    "ok": True,
                    "checked_at": "2026-04-06T12:18:35.453560+00:00",
                    "run_id": run_id,
                    "repo": "elastic/logstash",
                    "synced": ["VULN-001.md"],
                    "count": 1,
                    "disclosure_candidate_count": 0,
                    "completed_without_disclosure": True,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        receipt_path = run_dir / "notion_sync_stage_receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "stage": "NOTION_SYNC",
                    "next_stage": "DONE",
                    "stage_transition_target": "DONE",
                    "stage_transition_ready": True,
                    "stable_since": "2026-04-06T12:18:35.470370+00:00",
                    "confirmed_artifact_path": str(summary_path),
                    "stage_runtime_contract": {
                        "stage": "NOTION_SYNC",
                        "entered_at": "2026-04-06T12:18:02.545137+00:00",
                        "heartbeat_at": "2026-04-06T12:18:37.443646+00:00",
                        "lease_status": "completed",
                        "last_transition": "NOTION_SYNC->DONE",
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return {
            "run_id": run_id,
            "repo": "elastic/logstash",
            "stage": "MARKET_SUBMISSION_PREP",
            "failed_stage": "MARKET_SUBMISSION_PREP",
            "status": "queued",
            "updated_at": "2026-04-06T12:18:41.948241+00:00",
            "last_error": "",
            "events": [
                {
                    "ts": "2026-04-06T12:16:37.612885+00:00",
                    "level": "info",
                    "message": "阶段完成，进入 NOTION_SYNC completion=market_review-0jc4hmy0lfth attempt=market_review-1",
                },
                {
                    "ts": "2026-04-06T12:18:35.470370+00:00",
                    "level": "info",
                    "message": "NOTION_SYNC 完成：VULN-001.md；无可外发漏洞，流程结束",
                },
                {
                    "ts": "2026-04-06T12:18:37.453802+00:00",
                    "level": "info",
                    "message": "阶段完成，进入 DONE completion=notion_sync-1s09iptdjw2f attempt=notion_sync-1",
                },
            ],
            "artifacts": {
                "run_dir": str(run_dir),
                "notion_sync_stage_receipt": str(receipt_path),
                "notion_sync_summary": str(summary_path),
            },
        }

    def test_analyze_failed_pipeline_run_detects_reprove_poc_parse_logic(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-1"
        run_dir.mkdir(parents=True, exist_ok=True)
        vuln_path = run_dir / "vuln-001.md"
        vuln_path.write_text(
            "PoC script: `evidence/poc_token_version_not_revoked.py`\nOutput: `evidence/poc_token_version_not_revoked.out.txt`\n",
            encoding="utf-8",
        )
        summary_path = run_dir / "reprove_summary.json"
        summary_path.write_text(
            json.dumps(
                {
                    "results": [
                        {
                            "vuln_id": "VULN-001",
                            "title": "token still valid",
                            "passed": False,
                            "vuln_file": str(vuln_path),
                            "commands": [{"shell": "python3 evidence/poc_token_version_not_revoked.py"}],
                            "evidence": ["PoC script: `evidence/poc_token_version_not_revoked.py`"],
                            "failure_reasons": ["缺少可执行 PoC 文件"],
                            "output_files": ["evidence/poc_token_version_not_revoked.out.txt"],
                        }
                    ]
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-1",
            "repo": "Wei-Shaw/sub2api",
            "stage": "FAILED",
            "last_error": "REPROVE 失败：没有通过 PoC 实操验证的漏洞",
            "artifacts": {"reprove_summary": str(summary_path)},
        }

        diagnosis = self.module.analyze_failed_pipeline_run(run)

        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "reprove_poc_parse_logic")
        self.assertEqual(diagnosis["restart_stage"], "REPROVE")
        self.assertTrue(diagnosis["repairable"])

    def test_analyze_failed_pipeline_run_recovers_zero_findings_audit_report_with_stale_failure(self):
        run_id = "run-audit-zero"
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / run_id
        report_dir = self.tmp / "reports" / "auto-runs" / run_id
        vuln_dir = report_dir / "vulns"
        chains_dir = report_dir / "chains"
        run_dir.mkdir(parents=True, exist_ok=True)
        vuln_dir.mkdir(parents=True, exist_ok=True)
        chains_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / "INDEX.md").write_text(
            "# 审计索引\n\n本轮未确认任何满足“可执行 PoC + 本机真实运行输出 + 明确影响闭环”的漏洞。\n",
            encoding="utf-8",
        )
        (report_dir / "STATUS.md").write_text(
            "# 当前状态\n\n- 保留漏洞数：`0`\n- 未生成 `VULN-001.md`，原因是本轮没有达到保留标准的真实问题\n",
            encoding="utf-8",
        )
        (vuln_dir / "README.md").write_text("# 说明\n\n本目录为空。\n", encoding="utf-8")
        (chains_dir / "README.md").write_text("# 说明\n\n本目录为空。\n", encoding="utf-8")
        failure_receipt_path = run_dir / "audit_failure_receipt.json"
        failure_receipt_path.write_text(
            json.dumps(
                {
                    "stage": "AUDIT",
                    "decision": "failed",
                    "outcome": "error",
                    "reason_code": "stage_failed",
                    "issue_key": "audit_stage_exception",
                    "failure_reason": "AUDIT 失败：缺少 INDEX/STATUS/VULN 输出",
                    "repairable": False,
                    "restart_stage": "AUDIT",
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": run_id,
            "repo": "owner/repo",
            "stage": "FAILED",
            "failed_stage": "AUDIT",
            "status": "failed",
            "last_error": "AUDIT 失败：缺少 INDEX/STATUS/VULN 输出",
            "artifacts": {
                "run_dir": str(run_dir),
                "report_dir": str(report_dir),
                "audit_failure_receipt": str(failure_receipt_path),
            },
        }

        diagnosis = self.module.analyze_failed_pipeline_run(run)

        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "audit_zero_findings_report_ready")
        self.assertEqual(diagnosis["restart_stage"], "AUDIT")
        self.assertTrue(diagnosis["repairable"])

    def test_analyze_failed_pipeline_run_recovers_completed_audit_report_to_reprove(self):
        run_id = "run-audit-findings"
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / run_id
        report_dir = self.tmp / "reports" / "auto-runs" / run_id
        vuln_dir = report_dir / "vulns"
        run_dir.mkdir(parents=True, exist_ok=True)
        vuln_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / "INDEX.md").write_text("# 审计索引\n", encoding="utf-8")
        (report_dir / "STATUS.md").write_text("# 当前状态\n\n- 保留漏洞数：`1`\n", encoding="utf-8")
        (vuln_dir / "VULN-001.md").write_text("# 漏洞一\n", encoding="utf-8")
        failure_receipt_path = run_dir / "audit_failure_receipt.json"
        failure_receipt_path.write_text(
            json.dumps(
                {
                    "stage": "AUDIT",
                    "decision": "failed",
                    "outcome": "error",
                    "reason_code": "stage_failed",
                    "issue_key": "audit_stage_exception",
                    "failure_reason": "AUDIT 失败：缺少 INDEX/STATUS/VULN 输出",
                    "repairable": False,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": run_id,
            "repo": "owner/repo",
            "stage": "FAILED",
            "failed_stage": "AUDIT",
            "status": "failed",
            "last_error": "AUDIT 失败：缺少 INDEX/STATUS/VULN 输出",
            "artifacts": {
                "run_dir": str(run_dir),
                "report_dir": str(report_dir),
                "audit_failure_receipt": str(failure_receipt_path),
            },
        }

        diagnosis = self.module.analyze_failed_pipeline_run(run)

        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "audit_report_ready_after_failed_receipt")
        self.assertEqual(diagnosis["restart_stage"], "REPROVE")
        self.assertTrue(diagnosis["repairable"])

    def test_analyze_failed_pipeline_run_recovers_newer_failed_stage_receipt_to_next_stage(self):
        run_id = "run-notion-sync-recovered"
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        summary_path = run_dir / "notion_sync_summary.json"
        summary_path.write_text(
            json.dumps(
                {
                    "ok": True,
                    "checked_at": "2026-04-06T03:19:58.125697+00:00",
                    "synced": ["VULN-001.md"],
                    "count": 1,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        receipt_path = run_dir / "notion_sync_stage_receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "stage": "NOTION_SYNC",
                    "next_stage": "DISCLOSURE_ROUTE",
                    "stage_transition_target": "DISCLOSURE_ROUTE",
                    "stage_transition_ready": True,
                    "stable_since": "2026-04-06T03:19:26.934294+00:00",
                    "confirmed_artifact_path": str(summary_path),
                    "stage_runtime_contract": {
                        "heartbeat_at": "2026-04-06T03:19:58.137320+00:00",
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": run_id,
            "repo": "jenkinsci/jenkins",
            "stage": "FAILED",
            "failed_stage": "NOTION_SYNC",
            "status": "failed",
            "updated_at": "2026-04-05T14:14:37.350010+00:00",
            "last_error": "NOTION_SYNC 失败：Make sure the relevant pages and databases are shared with your integration",
            "stage_runtime": {
                "stage": "NOTION_SYNC",
                "entered_at": "2026-04-05T14:14:31.765780+00:00",
                "heartbeat_at": "2026-04-05T14:14:34.118384+00:00",
                "lease_status": "failed",
            },
            "artifacts": {
                "run_dir": str(run_dir),
                "notion_sync_stage_receipt": str(receipt_path),
                "notion_sync_summary": str(summary_path),
            },
        }

        diagnosis = self.module.analyze_failed_pipeline_run(run)

        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "failed_pipeline_stage_receipt_ready")
        self.assertEqual(diagnosis["restart_stage"], "DISCLOSURE_ROUTE")
        self.assertTrue(diagnosis["repairable"])
        self.assertIn("NOTION_SYNC", diagnosis["failure_reason"])
        self.assertIn("DISCLOSURE_ROUTE", diagnosis["failure_reason"])

    def test_infer_failed_pipeline_stage_receipt_recovery_ignores_stale_receipt_older_than_failure(self):
        run_id = "run-notion-sync-stale-receipt"
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        summary_path = run_dir / "notion_sync_summary.json"
        summary_path.write_text('{"ok": true}\n', encoding="utf-8")
        receipt_path = run_dir / "notion_sync_stage_receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "stage": "NOTION_SYNC",
                    "next_stage": "DISCLOSURE_ROUTE",
                    "stage_transition_ready": True,
                    "stable_since": "2026-04-05T14:10:00+00:00",
                    "confirmed_artifact_path": str(summary_path),
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": run_id,
            "repo": "jenkinsci/jenkins",
            "stage": "FAILED",
            "failed_stage": "NOTION_SYNC",
            "status": "failed",
            "updated_at": "2026-04-05T14:14:37.350010+00:00",
            "artifacts": {
                "run_dir": str(run_dir),
                "notion_sync_stage_receipt": str(receipt_path),
            },
        }

        diagnosis = self.module.infer_failed_pipeline_stage_receipt_recovery(run)

        self.assertIsNone(diagnosis)

    def test_tick_healthy_accepts_running_heartbeat(self):
        now = dt.datetime(2026, 3, 22, 4, 0, tzinfo=dt.timezone.utc)
        self.write_tick_heartbeat(
            {
                "ok": True,
                "status": "running",
                "started_at": "2026-03-22T03:50:00+00:00",
                "heartbeat_at": "2026-03-22T03:58:45+00:00",
            }
        )

        self.assertTrue(self.module.tick_healthy(now))

    def test_tick_healthy_rejects_stale_runtime_session_without_live_stage_progress(self):
        now = dt.datetime(2026, 3, 22, 4, 0, tzinfo=dt.timezone.utc)
        self.write_tick_heartbeat(
            {
                "ok": True,
                "status": "running",
                "started_at": "2026-03-22T03:00:00+00:00",
                "heartbeat_at": "2026-03-22T03:59:30+00:00",
            }
        )
        self.write_tick_runtime_session(
            "20260322-031500-vuln_pipeline_tick-123",
            [
                {
                    "ts": "2026-03-22T03:15:32.000000+00:00",
                    "level": "info",
                    "message": "session started",
                    "context": {"task": "vuln_pipeline_tick"},
                },
                {
                    "ts": "2026-03-22T03:15:32.500000+00:00",
                    "level": "info",
                    "message": "tick 开始推进状态机",
                },
            ],
        )
        state = {
            "runs": [
                {
                    "run_id": "run-stalled",
                    "repo": "owner/repo",
                    "stage": "PRE_CLEAN",
                    "status": "queued",
                    "updated_at": "2026-03-22T03:15:32+00:00",
                    "stage_runtime": {},
                }
            ]
        }

        with mock.patch.object(self.module, "load_vuln_pipeline_state", return_value=state):
            self.assertFalse(self.module.tick_healthy(now))

    def test_tick_healthy_accepts_stale_runtime_session_when_stage_progress_is_live(self):
        now = dt.datetime(2026, 3, 22, 4, 0, tzinfo=dt.timezone.utc)
        self.write_tick_heartbeat(
            {
                "ok": True,
                "status": "running",
                "started_at": "2026-03-22T03:00:00+00:00",
                "heartbeat_at": "2026-03-22T03:59:30+00:00",
            }
        )
        self.write_tick_runtime_session(
            "20260322-031500-vuln_pipeline_tick-123",
            [
                {
                    "ts": "2026-03-22T03:15:32.000000+00:00",
                    "level": "info",
                    "message": "session started",
                    "context": {"task": "vuln_pipeline_tick"},
                },
                {
                    "ts": "2026-03-22T03:15:32.500000+00:00",
                    "level": "info",
                    "message": "tick 开始推进状态机",
                },
            ],
        )
        state = {
            "runs": [
                {
                    "run_id": "run-active",
                    "repo": "owner/repo",
                    "stage": "DEPLOY",
                    "status": "running",
                    "updated_at": "2026-03-22T03:59:20+00:00",
                    "stage_runtime": {
                        "stage": "DEPLOY",
                        "attempt_number": 1,
                        "attempt_id": "deploy-1",
                        "lease_id": "lease-deploy",
                        "entered_at": "2026-03-22T03:15:32+00:00",
                        "heartbeat_at": "2026-03-22T03:59:20+00:00",
                        "progress_seq": 3,
                        "trigger_source": "tick",
                        "lease_status": "active",
                        "completion_token": "",
                        "last_transition": "",
                    },
                }
            ]
        }

        with mock.patch.object(self.module, "load_vuln_pipeline_state", return_value=state):
            self.assertTrue(self.module.tick_healthy(now))

    def test_tick_healthy_rejects_failed_marker_even_if_recent(self):
        now = dt.datetime(2026, 3, 22, 4, 0, tzinfo=dt.timezone.utc)
        self.write_tick_heartbeat(
            {
                "ok": False,
                "status": "failed",
                "started_at": "2026-03-22T03:50:00+00:00",
                "heartbeat_at": "2026-03-22T03:59:30+00:00",
                "finished_at": "2026-03-22T03:59:30+00:00",
                "exit_code": 1,
            }
        )

        self.assertFalse(self.module.tick_healthy(now))

    def test_tick_failure_reason_describes_stale_running_heartbeat(self):
        now = dt.datetime(2026, 3, 22, 4, 0, tzinfo=dt.timezone.utc)
        self.write_tick_heartbeat(
            {
                "ok": True,
                "status": "running",
                "started_at": "2026-03-22T03:00:00+00:00",
                "heartbeat_at": "2026-03-22T03:40:00+00:00",
            }
        )

        with mock.patch.object(self.module, "launchctl_print", return_value=subprocess.CompletedProcess(["launchctl"], 0, stdout="", stderr="")):
            with mock.patch.object(self.module, "tail_text", return_value=""):
                reason = self.module.tick_failure_reason(now)

        self.assertIn("运行中心跳已过期", reason)

    def test_tick_failure_reason_describes_stuck_runtime_session_under_wrapper_heartbeat(self):
        now = dt.datetime(2026, 3, 22, 4, 0, tzinfo=dt.timezone.utc)
        self.write_tick_heartbeat(
            {
                "ok": True,
                "status": "running",
                "started_at": "2026-03-22T03:00:00+00:00",
                "heartbeat_at": "2026-03-22T03:59:30+00:00",
            }
        )
        self.write_tick_runtime_session(
            "20260322-031500-vuln_pipeline_tick-123",
            [
                {
                    "ts": "2026-03-22T03:15:32.000000+00:00",
                    "level": "info",
                    "message": "session started",
                    "context": {"task": "vuln_pipeline_tick"},
                },
                {
                    "ts": "2026-03-22T03:15:32.500000+00:00",
                    "level": "info",
                    "message": "tick 开始推进状态机",
                },
            ],
        )
        state = {
            "runs": [
                {
                    "run_id": "run-stalled",
                    "repo": "owner/repo",
                    "stage": "PRE_CLEAN",
                    "status": "queued",
                    "updated_at": "2026-03-22T03:15:32+00:00",
                    "stage_runtime": {},
                }
            ]
        }

        with mock.patch.object(self.module, "load_vuln_pipeline_state", return_value=state):
            with mock.patch.object(self.module, "launchctl_print", return_value=subprocess.CompletedProcess(["launchctl"], 0, stdout="", stderr="")):
                with mock.patch.object(self.module, "tail_text", return_value=""):
                    reason = self.module.tick_failure_reason(now)

        self.assertIn("wrapper 心跳仍在刷新", reason)
        self.assertIn("tick 开始推进状态机", reason)

    def test_tick_repairs_accepts_run_forever_launchagent_args(self):
        now = dt.datetime(2026, 3, 25, 3, 29, tzinfo=dt.timezone.utc)
        tick_script = self.tmp / "scripts" / "vuln_pipeline_tick.sh"
        run_forever_script = self.tmp / "scripts" / "vuln_pipeline_run_forever.sh"
        tick_script.parent.mkdir(parents=True, exist_ok=True)
        tick_script.write_text("#!/bin/zsh\n", encoding="utf-8")
        run_forever_script.write_text("#!/bin/zsh\n", encoding="utf-8")
        tick_script.chmod(0o755)
        run_forever_script.chmod(0o755)
        self.module.TICK_SCRIPT = tick_script
        self.module.TICK_RUN_FOREVER_SCRIPT = run_forever_script
        self.module.TICK_PLIST = self.tmp / "com.silas.vuln.pipeline.tick.plist"
        self.module.TICK_PLIST.write_bytes(
            plistlib.dumps(
                {
                    "Label": "com.silas.vuln.pipeline.tick",
                    "ProgramArguments": [
                        "/bin/zsh",
                        "-lc",
                        f"/bin/zsh {run_forever_script}",
                    ],
                    "KeepAlive": True,
                    "RunAtLoad": True,
                }
            )
        )
        self.write_tick_heartbeat(
            {
                "ok": True,
                "status": "running",
                "started_at": "2026-03-25T03:23:27+00:00",
                "heartbeat_at": "2026-03-25T03:28:45+00:00",
            }
        )

        with mock.patch.object(
            self.module,
            "launchctl_print",
            return_value=subprocess.CompletedProcess(
                ["launchctl"],
                0,
                stdout="service = com.silas.vuln.pipeline.tick\nstate = running\nactive count = 1\nlast exit code = 0\n",
                stderr="",
            ),
        ), mock.patch.object(self.module, "launchctl_reload") as reload_mock, mock.patch.object(
            self.module, "launchctl_kickstart"
        ) as kickstart_mock:
            repairs = self.module.tick_repairs(now)

        self.assertEqual(repairs, [])
        reload_mock.assert_not_called()
        kickstart_mock.assert_not_called()

    def test_tick_repairs_does_not_kickstart_running_job_without_last_exit_code(self):
        now = dt.datetime(2026, 3, 25, 3, 29, tzinfo=dt.timezone.utc)
        tick_script = self.tmp / "scripts" / "vuln_pipeline_tick.sh"
        run_forever_script = self.tmp / "scripts" / "vuln_pipeline_run_forever.sh"
        tick_script.parent.mkdir(parents=True, exist_ok=True)
        tick_script.write_text("#!/bin/zsh\n", encoding="utf-8")
        run_forever_script.write_text("#!/bin/zsh\n", encoding="utf-8")
        tick_script.chmod(0o755)
        run_forever_script.chmod(0o755)
        self.module.TICK_SCRIPT = tick_script
        self.module.TICK_RUN_FOREVER_SCRIPT = run_forever_script
        self.module.TICK_PLIST = self.tmp / "com.silas.vuln.pipeline.tick.plist"
        self.module.TICK_PLIST.write_bytes(
            plistlib.dumps(
                {
                    "Label": "com.silas.vuln.pipeline.tick",
                    "ProgramArguments": [
                        "/bin/zsh",
                        "-lc",
                        f"/bin/zsh {run_forever_script}",
                    ],
                    "KeepAlive": True,
                    "RunAtLoad": True,
                }
            )
        )
        self.write_tick_heartbeat(
            {
                "ok": True,
                "status": "running",
                "started_at": "2026-03-25T03:23:27+00:00",
                "heartbeat_at": "2026-03-25T03:28:45+00:00",
            }
        )

        with mock.patch.object(
            self.module,
            "launchctl_print",
            return_value=subprocess.CompletedProcess(
                ["launchctl"],
                0,
                stdout="service = com.silas.vuln.pipeline.tick\nstate = running\nactive count = 1\npid = 669\n",
                stderr="",
            ),
        ), mock.patch.object(self.module, "launchctl_reload") as reload_mock, mock.patch.object(
            self.module, "launchctl_kickstart"
        ) as kickstart_mock:
            repairs = self.module.tick_repairs(now)

        self.assertEqual(repairs, [])
        reload_mock.assert_not_called()
        kickstart_mock.assert_not_called()

    def test_analyze_failed_pipeline_run_prefers_reprove_structured_poc_handoff(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-1"
        run_dir.mkdir(parents=True, exist_ok=True)
        vuln_path = run_dir / "vuln-001.md"
        vuln_path.write_text(
            "PoC script: `evidence/poc_token_version_not_revoked.py`\nOutput: `evidence/poc_token_version_not_revoked.out.txt`\n",
            encoding="utf-8",
        )
        summary_path = run_dir / "reprove_summary.json"
        summary_path.write_text(json.dumps({"results": []}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        handoff_path = run_dir / "reprove_structured_poc_handoff.json"
        handoff_path.write_text(
            json.dumps(
                {
                    "coverage_key": "reprove_structured_poc_handoff",
                    "items": [
                        {
                            "vuln_id": "VULN-001",
                            "title": "token still valid",
                            "passed": False,
                            "vuln_file": str(vuln_path),
                            "commands": [{"shell": "python3 evidence/poc_token_version_not_revoked.py"}],
                            "failure_reasons": ["缺少可执行 PoC 文件"],
                            "output_files": ["evidence/poc_token_version_not_revoked.out.txt"],
                            "parse_failure_reason_code": "poc_reference_not_parsed",
                        }
                    ],
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-1",
            "repo": "Wei-Shaw/sub2api",
            "stage": "FAILED",
            "last_error": "REPROVE 失败：没有通过 PoC 实操验证的漏洞",
            "artifacts": {
                "reprove_summary": str(summary_path),
                "reprove_structured_poc_handoff": str(handoff_path),
            },
        }

        diagnosis = self.module.analyze_failed_pipeline_run(run)

        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "reprove_poc_parse_logic")
        self.assertEqual(diagnosis["restart_stage"], "REPROVE")
        self.assertTrue(diagnosis["repairable"])

    def test_analyze_failed_pipeline_run_returns_generic_diagnosis_for_other_failures(self):
        run = {
            "run_id": "run-x",
            "repo": "owner/repo",
            "stage": "FAILED",
            "last_error": "REPORT 失败：模板渲染崩溃",
            "artifacts": {},
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=None):
            diagnosis = self.module.analyze_failed_pipeline_run(run)

        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "generic_failed_run")
        self.assertFalse(diagnosis["repairable"])
        self.assertIn("模板渲染崩溃", diagnosis["failure_reason"])

    def test_analyze_failed_pipeline_run_prefers_dynamic_logic_repair(self):
        run = {
            "run_id": "run-dynamic",
            "repo": "owner/repo",
            "stage": "FAILED",
            "last_error": "REPORT 失败：模板渲染崩溃",
            "artifacts": {},
        }
        dynamic = {
            "repairable": True,
            "issue_key": "report_template_logic_bug",
            "restart_stage": "REPORT",
            "failure_reason": "REPORT 模板逻辑错误已修复",
            "repair_note": "watchdog fixed report template logic and will restart from REPORT",
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=dynamic):
            diagnosis = self.module.analyze_failed_pipeline_run(run)

        self.assertEqual(diagnosis["issue_key"], "report_template_logic_bug")
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "REPORT")

    def test_analyze_failed_pipeline_run_recovers_deploy_healthcheck_transition_from_receipts(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-deploy-failed"
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "deploy_receipt.json").write_text(
            json.dumps(
                {
                    "success": True,
                    "service_urls": ["http://127.0.0.1:8030/"],
                    "health_urls": ["http://127.0.0.1:8040/"],
                    "ports": [8030, 8040],
                    "cleanup_cmds": ["docker rm -f doris-all-repair || true"],
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (run_dir / "deploy_shared_verdict_receipt.json").write_text(
            json.dumps(
                {
                    "stage": "DEPLOY",
                    "verdict": "pass",
                    "observed_state": "deploy_verdict_confirmed",
                    "observation_count": 5,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-deploy-failed",
            "repo": "apache/doris",
            "stage": "FAILED",
            "status": "failed",
            "failed_stage": "DEPLOY",
            "last_error": "DEPLOY 失败：命令静默超时（600s）：codex exec -m gpt-5.4 -",
            "artifacts": {"run_dir": str(run_dir)},
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_failed_pipeline_run(run)

        dynamic_repair.assert_not_called()
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "deploy_healthcheck_transition_stuck")
        self.assertEqual(diagnosis["restart_stage"], "HEALTHCHECK")
        self.assertIn("observations=5", diagnosis["failure_reason"])

    def test_analyze_failed_pipeline_run_recovers_legacy_send_mail_err_aborted_failure_receipt(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-send-mail"
        run_dir.mkdir(parents=True, exist_ok=True)
        receipt_path = run_dir / "send_mail_failure_receipt.json"
        err_aborted = (
            "browser navigate failed: Error: INVALID_REQUEST: Error: Error: "
            "page.goto: net::ERR_ABORTED at https://mail.proton.me/u/0/inbox"
        )
        receipt_path.write_text(
            json.dumps(
                {
                    "stage": "SEND_MAIL",
                    "reason_code": "stage_failed",
                    "issue_key": "send_mail_stage_exception",
                    "failure_class": "stage_failure",
                    "failure_family": "stage_failure",
                    "repairable": False,
                    "restart_stage": "SEND_MAIL",
                    "watchdog_repair_policy": "record_failure_receipt_only",
                    "local_verdict": "stage_failure_recorded",
                    "failure_reason": f"SEND_MAIL 失败：{err_aborted}",
                    "source_payload": {
                        "preflight_only": True,
                        "exception_message": f"SEND_MAIL 失败：{err_aborted}",
                        "preflight_error": {
                            "message": err_aborted,
                        },
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-send-mail",
            "repo": "owner/repo",
            "stage": "FAILED",
            "last_error": f"SEND_MAIL 失败：{err_aborted}",
            "artifacts": {
                "run_dir": str(run_dir),
                "send_mail_failure_receipt": str(receipt_path),
            },
            "events": [],
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_failed_pipeline_run(run)

        dynamic_repair.assert_not_called()
        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "send_mail_navigation_aborted")
        self.assertEqual(diagnosis["reason_code"], "send_mail_navigation_aborted")
        self.assertEqual(diagnosis["failure_class"], "ui_adapter_failure")
        self.assertEqual(diagnosis["failure_family"], "ui_adapter_failure")
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "SEND_MAIL")
        self.assertEqual(diagnosis["watchdog_repair_policy"], "requeue_same_stage_for_watchdog_repair")
        self.assertEqual(diagnosis["local_verdict"], "watchdog_repairable")
        self.assertEqual(diagnosis["next_action"], "restart:SEND_MAIL")
        self.assertEqual(diagnosis["blocking_key"], "send_mail:navigation_aborted")
        self.assertIn("ERR_ABORTED", diagnosis["failure_reason"])

    def test_analyze_failed_pipeline_run_recovers_legacy_report_timeout_failure_receipt(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-report-timeout"
        run_dir.mkdir(parents=True, exist_ok=True)
        receipt_path = run_dir / "report_failure_receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "receipt_kind": "failure_receipt",
                    "snapshot_kind": "failure_receipt",
                    "run_id": "run-report-timeout",
                    "repo": "magento/magento2",
                    "stage": "REPORT",
                    "decision": "failed",
                    "outcome": "error",
                    "issue_key": "report_stage_exception",
                    "reason_code": "stage_failed",
                    "failure_reason": "命令超时（1200s）：codex exec -m gpt-5.4 -",
                    "failure_class": "stage_failure",
                    "failure_family": "stage_failure",
                    "watchdog_repair_policy": "record_failure_receipt_only",
                    "local_verdict": "stage_failure_recorded",
                    "next_action": "watchdog_followup",
                    "repairable": False,
                    "restart_stage": "REPORT",
                    "timeout_seconds": 1200,
                    "failure_receipt_path": str(receipt_path),
                    "source_path": str(receipt_path),
                    "source_kind": "failure_receipt",
                    "fallback_origin": "REPORT",
                    "source_payload": {
                        "timeout_seconds": 1200,
                        "exception_message": "命令超时（1200s）：codex exec -m gpt-5.4 -",
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-report-timeout",
            "repo": "magento/magento2",
            "stage": "FAILED",
            "status": "failed",
            "failed_stage": "REPORT",
            "retry": {"REPORT": 1},
            "next_retry_at": "",
            "last_error": "命令超时（1200s）：codex exec -m gpt-5.4 -",
            "artifacts": {
                "run_dir": str(run_dir),
                "report_failure_receipt": str(receipt_path),
            },
            "events": [],
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_failed_pipeline_run(run)

        dynamic_repair.assert_not_called()
        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "legacy_report_timeout_misclassified")
        self.assertEqual(diagnosis["reason_code"], "legacy_report_timeout_misclassified")
        self.assertEqual(diagnosis["failure_class"], "internal_pipeline_logic")
        self.assertEqual(diagnosis["failure_family"], "internal_pipeline_logic")
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "REPORT")
        self.assertEqual(diagnosis["watchdog_repair_policy"], "requeue_same_stage_for_watchdog_repair")
        self.assertEqual(diagnosis["local_verdict"], "watchdog_repairable")
        self.assertEqual(diagnosis["next_action"], "restart:REPORT")
        self.assertEqual(diagnosis["blocking_key"], "report:timeout_misclassified")
        self.assertEqual(diagnosis["failure_receipt"]["timeout_seconds"], 1200)

    def test_analyze_failed_pipeline_run_prefers_self_iterate_failure_receipt_for_vuln_pipeline(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate"
        run_dir.mkdir(parents=True, exist_ok=True)
        receipt_path = run_dir / "self_iterate_execute_failure_receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "receipt_kind": "failure_receipt",
                    "snapshot_kind": "failure_receipt",
                    "run_id": "run-self-iterate",
                    "repo": "owner/repo",
                    "stage": "SELF_ITERATE_EXECUTE",
                    "decision": "deferred",
                    "outcome": "blocked",
                    "issue_key": "self_iterate_missing_symbol",
                    "reason_code": "missing_symbol",
                    "failure_reason": "SELF_ITERATE_EXECUTE preflight failed: missing helper symbol first_nonempty_text",
                    "failure_class": "bad_stage_contract",
                    "failure_family": "bad_stage_contract",
                    "watchdog_repair_policy": "requeue_same_stage_for_watchdog_repair",
                    "local_verdict": "watchdog_repairable",
                    "next_action": "restart:SELF_ITERATE_EXECUTE",
                    "repairable": True,
                    "restart_stage": "SELF_ITERATE_EXECUTE",
                    "repair_note": "watchdog preflight detected missing helper symbol first_nonempty_text",
                    "blocking_key": "missing_symbol:first_nonempty_text",
                    "failure_receipt_path": str(receipt_path),
                    "source_path": str(receipt_path),
                    "source_kind": "failure_receipt",
                    "fallback_origin": "SELF_ITERATE_EXECUTE",
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-self-iterate",
            "repo": "owner/repo",
            "run_type": "vuln_pipeline",
            "stage": "FAILED",
            "status": "failed",
            "last_error": "SELF_ITERATE_EXECUTE 异常：NameError: name 'first_nonempty_text' is not defined",
            "artifacts": {
                "run_dir": str(run_dir),
                "self_iterate_execute_failure_receipt": str(receipt_path),
            },
            "events": [],
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_failed_pipeline_run(run)

        dynamic_repair.assert_not_called()
        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "self_iterate_missing_symbol")
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_EXECUTE")
        self.assertEqual(diagnosis["reason_code"], "missing_symbol")
        self.assertEqual(diagnosis["failure_class"], "bad_stage_contract")

    def test_analyze_failed_pipeline_run_recovers_missing_symbol_from_last_error_when_failure_receipt_was_overwritten(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-overwritten"
        run_dir.mkdir(parents=True, exist_ok=True)
        receipt_path = run_dir / "self_iterate_execute_failure_receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "receipt_kind": "failure_receipt",
                    "snapshot_kind": "failure_receipt",
                    "run_id": "run-self-iterate-overwritten",
                    "repo": "owner/repo",
                    "stage": "SELF_ITERATE_EXECUTE",
                    "decision": "failed",
                    "outcome": "error",
                    "issue_key": "watchdog_repair_codex_cli_missing",
                    "reason_code": "watchdog_repair_codex_cli_missing",
                    "failure_reason": "watchdog dynamic repair skipped: codex executable not found",
                    "failure_class": "unavailable",
                    "failure_family": "unavailable",
                    "watchdog_repair_policy": "record_failure_receipt_only",
                    "local_verdict": "stage_failure_recorded",
                    "next_action": "watchdog_followup",
                    "repairable": False,
                    "restart_stage": "SELF_ITERATE_EXECUTE",
                    "repair_note": "stale overwritten receipt",
                    "failure_receipt_path": str(receipt_path),
                    "source_path": str(receipt_path),
                    "source_kind": "failure_receipt",
                    "fallback_origin": "SELF_ITERATE_EXECUTE",
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-self-iterate-overwritten",
            "repo": "owner/repo",
            "run_type": "vuln_pipeline",
            "stage": "FAILED",
            "status": "failed",
            "last_error": "SELF_ITERATE_EXECUTE 异常：NameError: name 'first_nonempty_text' is not defined",
            "artifacts": {
                "run_dir": str(run_dir),
                "self_iterate_execute_failure_receipt": str(receipt_path),
            },
            "events": [],
        }

        diagnosis = self.module.analyze_failed_pipeline_run(run)

        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "self_iterate_missing_symbol")
        self.assertEqual(diagnosis["reason_code"], "missing_symbol")
        self.assertEqual(diagnosis["failure_class"], "bad_stage_contract")
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_EXECUTE")
        self.assertEqual(diagnosis["next_action"], "restart:SELF_ITERATE_EXECUTE")
        self.assertEqual(diagnosis["blocking_key"], "missing_symbol:first_nonempty_text")

    def test_analyze_failed_pipeline_run_recovers_deploy_relay_auth_env_leak_from_stale_failure_receipt(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-deploy-relay-leak"
        run_dir.mkdir(parents=True, exist_ok=True)
        receipt_path = run_dir / "deploy_failure_receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "receipt_kind": "failure_receipt",
                    "snapshot_kind": "failure_receipt",
                    "run_id": "run-deploy-relay-leak",
                    "repo": "apache/seatunnel",
                    "stage": "DEPLOY",
                    "decision": "failed",
                    "outcome": "error",
                    "issue_key": "external_invalid_openai_api_key",
                    "reason_code": "external_invalid_openai_api_key",
                    "failure_reason": "stale failure receipt misclassified the deploy error as an external invalid key",
                    "failure_class": "none",
                    "failure_family": "none",
                    "watchdog_repair_policy": "record_failure_receipt_only",
                    "local_verdict": "stage_failure_recorded",
                    "next_action": "watchdog_followup",
                    "repairable": False,
                    "restart_stage": "DEPLOY",
                    "repair_note": "stale overwritten receipt",
                    "failure_receipt_path": str(receipt_path),
                    "source_path": str(receipt_path),
                    "source_kind": "failure_receipt",
                    "fallback_origin": "DEPLOY",
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        deploy_log_path = run_dir / "deploy_codex.log"
        deploy_log_path.write_text(
            "\n".join(
                [
                    "OpenAI Codex v0.114.0 (research preview)",
                    "provider: openai",
                    "Reconnecting... 1/5 (unexpected status 401 Unauthorized: Incorrect API key provided: sk-7ed8b*******************************************************f8d4. You can find your API key at https://platform.openai.com/account/api-keys., url: https://api.openai.com/v1/responses, cf-ray: 9db3a088cbd0ea2c-ICN, request id: req_628b4093904543d7899b2a8effe17d70)",
                    "ERROR: unexpected status 401 Unauthorized: Incorrect API key provided: sk-7ed8b*******************************************************f8d4. You can find your API key at https://platform.openai.com/account/api-keys., url: https://api.openai.com/v1/responses, cf-ray: 9db3a0f6bee1d1e1-ICN, request id: req_a2d1b9a3870642548f603f2a67a4fb69",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-deploy-relay-leak",
            "repo": "apache/seatunnel",
            "run_type": "vuln_pipeline",
            "stage": "FAILED",
            "status": "failed",
            "last_error": (
                "DEPLOY 失败（codex 部署）：ERROR: unexpected status 401 Unauthorized: "
                "Incorrect API key provided: sk-7ed8b, url: https://api.openai.com/v1/responses"
            ),
            "artifacts": {
                "run_dir": str(run_dir),
                "deploy_failure_receipt": str(receipt_path),
            },
            "events": [],
        }

        with mock.patch.object(
            self.module,
            "configured_codex_base_url_for_watchdog_failure_classification",
            return_value="http://relay.internal/v1",
        ), mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_failed_pipeline_run(run)

        dynamic_repair.assert_not_called()
        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "codex_relay_auth_env_leak")
        self.assertEqual(diagnosis["reason_code"], "codex_relay_auth_env_leak")
        self.assertEqual(diagnosis["failure_class"], "env_injection_bug")
        self.assertEqual(diagnosis["failure_family"], "internal_pipeline_logic")
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "DEPLOY")
        self.assertEqual(diagnosis["watchdog_repair_policy"], "requeue_same_stage_for_watchdog_repair")
        self.assertEqual(diagnosis["local_verdict"], "watchdog_repairable")
        self.assertEqual(diagnosis["next_action"], "restart:DEPLOY")
        self.assertEqual(diagnosis["blocking_key"], "codex:relay_auth_env_leak:deploy")
        self.assertEqual(diagnosis["critical_artifact_path"], str(deploy_log_path))

    def test_analyze_failed_pipeline_run_keeps_explicit_nonrepairable_deploy_failure_receipt(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-deploy-nonrepairable"
        run_dir.mkdir(parents=True, exist_ok=True)
        receipt_path = run_dir / "deploy_failure_receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "receipt_kind": "failure_receipt",
                    "snapshot_kind": "failure_receipt",
                    "run_id": "run-deploy-nonrepairable",
                    "repo": "owner/repo",
                    "stage": "DEPLOY",
                    "decision": "failed",
                    "outcome": "error",
                    "issue_key": "deploy_stage_exception",
                    "reason_code": "stage_failed",
                    "failure_reason": (
                        "DEPLOY 失败（clone）：Cloning into '/tmp/owner__repo'... "
                        "remote: Repository not found. "
                        "fatal: repository 'https://github.com/owner/repo.git/' not found"
                    ),
                    "failure_class": "stage_failure",
                    "failure_family": "stage_failure",
                    "watchdog_repair_policy": "record_failure_receipt_only",
                    "local_verdict": "stage_failure_recorded",
                    "next_action": "watchdog_followup",
                    "repairable": False,
                    "restart_stage": "DEPLOY",
                    "repair_note": "watchdog recorded the pipeline stage failure for follow-up",
                    "critical_artifact_path": str(run_dir / "deploy_stage_receipt.json"),
                    "failure_signature": "sig-deploy-nonrepairable",
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-deploy-nonrepairable",
            "repo": "owner/repo",
            "run_type": "vuln_pipeline",
            "stage": "FAILED",
            "failed_stage": "DEPLOY",
            "status": "failed",
            "last_error": (
                "DEPLOY 失败（clone）：Cloning into '/tmp/owner__repo'... "
                "remote: Repository not found. "
                "fatal: repository 'https://github.com/owner/repo.git/' not found"
            ),
            "artifacts": {
                "run_dir": str(run_dir),
                "deploy_failure_receipt": str(receipt_path),
            },
            "events": [],
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_failed_pipeline_run(run)

        dynamic_repair.assert_not_called()
        self.assertIsNotNone(diagnosis)
        self.assertEqual(diagnosis["issue_key"], "deploy_stage_exception")
        self.assertEqual(diagnosis["reason_code"], "stage_failed")
        self.assertEqual(diagnosis["failure_class"], "stage_failure")
        self.assertEqual(diagnosis["failure_family"], "stage_failure")
        self.assertFalse(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "DEPLOY")
        self.assertEqual(diagnosis["watchdog_repair_policy"], "record_failure_receipt_only")
        self.assertEqual(diagnosis["local_verdict"], "stage_failure_recorded")
        self.assertEqual(diagnosis["next_action"], "watchdog_followup")
        self.assertEqual(diagnosis["failure_signature"], "sig-deploy-nonrepairable")
        self.assertEqual(diagnosis["failure_receipt"]["issue_key"], "deploy_stage_exception")

    def test_restart_pipeline_run_refreshes_state_timestamp_and_tick_index(self):
        state = {
            "runs": [
                {
                    "run_id": "run-requeue",
                    "repo": "_self_iterate",
                    "stage": "SELF_ITERATE_EXECUTE",
                    "status": "running",
                    "updated_at": "2026-03-17T12:39:40.378617+00:00",
                    "retry": {},
                    "stage_runtime": {
                        "stage": "SELF_ITERATE_EXECUTE",
                        "lease_status": "renewed",
                        "heartbeat_at": "2026-03-17T12:39:40.378597+00:00",
                    },
                }
            ],
            "updated_at": "2026-03-17T12:39:40.378627+00:00",
        }

        class FakeModule:
            def __init__(self, payload):
                self.state = payload
                self.saved = None

            def load_state(self):
                return self.state

            def append_event(self, run, note, level="warn"):
                run.setdefault("events", []).append({"message": note, "level": level})

            def record_run_state_change(self, state, run):
                run["updated_at"] = "2026-03-17T14:48:00+00:00"
                state["updated_at"] = "2026-03-17T14:48:00+00:00"

            def build_tick_actionable_index(self, state):
                return {"ready_run_ids": [run["run_id"] for run in state.get("runs", []) if run.get("status") == "queued"]}

            def save_state(self, state):
                self.saved = json.loads(json.dumps(state))

        fake_module = FakeModule(state)

        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_module):
            result = self.module.restart_pipeline_run(
                "run-requeue",
                "SELF_ITERATE_EXECUTE",
                "watchdog re-queued stuck execute",
            )

        self.assertEqual(result, "restarted run-requeue from SELF_ITERATE_EXECUTE")
        self.assertIsNotNone(fake_module.saved)
        saved_run = fake_module.saved["runs"][0]
        self.assertEqual(saved_run["status"], "queued")
        self.assertEqual(saved_run["stage"], "SELF_ITERATE_EXECUTE")
        self.assertEqual(saved_run["updated_at"], "2026-03-17T14:48:00+00:00")
        self.assertEqual(saved_run["stage_runtime"]["lease_status"], "failed")
        self.assertEqual(saved_run["stage_runtime"]["last_progress_note"], "watchdog re-queued stuck execute")
        self.assertEqual(fake_module.saved["updated_at"], "2026-03-17T14:48:00+00:00")
        self.assertEqual(fake_module.saved["tick_index"]["ready_run_ids"], ["run-requeue"])

    def test_restart_pipeline_run_archives_stale_failure_receipt_for_target_stage(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-requeue"
        run_dir.mkdir(parents=True, exist_ok=True)
        stale_receipt = run_dir / "notion_sync_failure_receipt.json"
        stale_receipt.write_text('{"decision":"failed"}\n', encoding="utf-8")
        state = {
            "runs": [
                {
                    "run_id": "run-requeue",
                    "repo": "apache/doris",
                    "stage": "FAILED",
                    "failed_stage": "NOTION_SYNC",
                    "status": "failed",
                    "last_error": "NOTION_SYNC failed",
                    "artifacts": {
                        "run_dir": str(run_dir),
                        "notion_sync_failure_receipt": str(stale_receipt),
                    },
                    "retry": {},
                    "stage_runtime": {
                        "stage": "NOTION_SYNC",
                        "lease_status": "failed",
                        "heartbeat_at": "2026-04-05T13:02:32+00:00",
                    },
                }
            ],
            "updated_at": "2026-04-05T13:02:35+00:00",
        }

        class FakeModule:
            def __init__(self, payload, receipt_path):
                self.state = payload
                self.receipt_path = receipt_path
                self.saved = None

            def load_state(self):
                return self.state

            def pipeline_failure_receipt_path(self, run, stage_name):
                if stage_name != "NOTION_SYNC":
                    raise AssertionError(stage_name)
                return self.receipt_path

            def append_event(self, run, note, level="warn"):
                run.setdefault("events", []).append({"message": note, "level": level})

            def record_run_state_change(self, state, run):
                run["updated_at"] = "2026-04-06T03:00:28+00:00"
                state["updated_at"] = "2026-04-06T03:00:28+00:00"

            def build_tick_actionable_index(self, state):
                return {"ready_run_ids": [run["run_id"] for run in state.get("runs", []) if run.get("status") == "queued"]}

            def save_state(self, state):
                self.saved = json.loads(json.dumps(state))

        fake_module = FakeModule(state, stale_receipt)

        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_module):
            result = self.module.restart_pipeline_run(
                "run-requeue",
                "NOTION_SYNC",
                "operator resumed run after fixing private_blog Notion integration permissions (precise replay)",
            )

        self.assertEqual(result, "restarted run-requeue from NOTION_SYNC")
        self.assertFalse(stale_receipt.exists())
        backups = sorted(run_dir.glob("notion_sync_failure_receipt.json.bak.*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(encoding="utf-8"), '{"decision":"failed"}\n')
        self.assertIsNotNone(fake_module.saved)
        saved_run = fake_module.saved["runs"][0]
        self.assertEqual(saved_run["stage"], "NOTION_SYNC")
        self.assertEqual(saved_run["status"], "queued")
        self.assertEqual(saved_run["failed_stage"], "")
        self.assertEqual(saved_run["last_error"], "")

    def test_is_stalled_pipeline_run_detects_long_running_nonterminal_run(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        run = {
            "run_id": "run-stalled",
            "repo": "owner/repo",
            "stage": "REPORT",
            "status": "queued",
            "updated_at": "2026-03-15T09:20:00+00:00",
            "next_retry_at": "",
        }

        self.assertTrue(self.module.is_stalled_pipeline_run(now, run))

    def test_is_stalled_pipeline_run_skips_clean_handoff_queued_run_behind_active_worker(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        waiting_run = {
            "run_id": "run-queued",
            "repo": "owner/django",
            "stage": "DEPLOY",
            "status": "queued",
            "created_at": "2026-03-15T09:25:00+00:00",
            "updated_at": "2026-03-15T09:25:00+00:00",
            "next_retry_at": "",
            "stage_runtime": {
                "stage": "PRE_CLEAN",
                "attempt_number": 1,
                "attempt_id": "pre_clean-1",
                "lease_id": "lease-pre-clean",
                "entered_at": "2026-03-15T09:24:00+00:00",
                "heartbeat_at": "2026-03-15T09:24:55+00:00",
                "progress_seq": 0,
                "trigger_source": "tick",
                "lease_status": "completed",
                "completion_token": "pre-clean-finished",
                "last_transition": "PRE_CLEAN->DEPLOY",
            },
        }
        active_run = {
            "run_id": "run-active",
            "repo": "owner/aspnetcore",
            "stage": "AUDIT",
            "status": "running",
            "created_at": "2026-03-15T09:00:00+00:00",
            "updated_at": "2026-03-15T09:59:40+00:00",
            "next_retry_at": "",
            "stage_runtime": {
                "stage": "AUDIT",
                "attempt_number": 4,
                "attempt_id": "audit-4",
                "lease_id": "lease-audit",
                "entered_at": "2026-03-15T09:59:40+00:00",
                "heartbeat_at": "2026-03-15T09:59:40+00:00",
                "progress_seq": 0,
                "trigger_source": "tick",
                "lease_status": "active",
                "completion_token": "",
                "last_transition": "",
            },
        }
        state = {"runs": [active_run, waiting_run]}

        self.assertFalse(self.module.is_stalled_pipeline_run(now, waiting_run, state))

    def test_is_stalled_pipeline_run_respects_recent_stage_runtime_heartbeat(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        run = {
            "run_id": "run-renewed",
            "repo": "owner/repo",
            "stage": "REPORT",
            "status": "queued",
            "updated_at": "2026-03-15T09:20:00+00:00",
            "next_retry_at": "",
            "stage_runtime": {
                "stage": "REPORT",
                "attempt_number": 2,
                "attempt_id": "report-2",
                "lease_id": "lease-renewed",
                "entered_at": "2026-03-15T09:00:00+00:00",
                "heartbeat_at": "2026-03-15T09:59:30+00:00",
                "progress_seq": 4,
                "trigger_source": "tick",
                "lease_status": "renewed",
                "completion_token": "",
                "last_transition": "",
            },
        }

        self.assertFalse(self.module.is_stalled_pipeline_run(now, run))

    def test_is_stalled_pipeline_run_respects_deploy_stage_specific_grace_window(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        run = {
            "run_id": "run-deploy-long",
            "repo": "owner/repo",
            "stage": "DEPLOY",
            "status": "running",
            "updated_at": "2026-03-15T09:20:00+00:00",
            "next_retry_at": "",
            "stage_runtime": {
                "stage": "DEPLOY",
                "attempt_number": 1,
                "attempt_id": "deploy-1",
                "lease_id": "lease-deploy",
                "entered_at": "2026-03-15T09:20:00+00:00",
                "heartbeat_at": "2026-03-15T09:21:00+00:00",
                "progress_seq": 0,
                "trigger_source": "tick",
                "lease_status": "active",
                "completion_token": "",
                "last_transition": "",
            },
        }

        fake_pipeline_module = mock.Mock()
        fake_pipeline_module.run_stage_lease_grace_seconds.return_value = 2730
        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_pipeline_module):
            self.assertTrue(self.module.recent_stage_runtime_heartbeat(now, run))
            self.assertFalse(self.module.is_stalled_pipeline_run(now, run))

    def test_is_stalled_pipeline_run_respects_recovered_queued_deploy_with_live_subprocess(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        run = {
            "run_id": "run-deploy-recovered",
            "repo": "owner/repo",
            "stage": "DEPLOY",
            "status": "queued",
            "updated_at": "2026-03-15T09:20:00+00:00",
            "next_retry_at": "",
            "stage_runtime": {
                "stage": "DEPLOY",
                "attempt_number": 1,
                "attempt_id": "deploy-1",
                "lease_id": "lease-deploy",
                "entered_at": "2026-03-15T09:20:00+00:00",
                "heartbeat_at": "2026-03-15T04:21:00+00:00",
                "progress_seq": 0,
                "trigger_source": "tick",
                "lease_status": "recovered_queued",
                "completion_token": "",
                "last_transition": "",
                "owner_pid": "",
                "subprocess_pid": 54321,
                "recovered_queued_after_restart": True,
            },
        }

        fake_pipeline_module = mock.Mock()
        fake_pipeline_module.run_stage_lease_grace_seconds.return_value = 14430
        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_pipeline_module), mock.patch.object(
            self.module,
            "is_pid_alive",
            side_effect=lambda pid: int(pid) == 54321,
        ):
            self.assertTrue(self.module.recent_stage_runtime_heartbeat(now, run))
            self.assertFalse(self.module.is_stalled_pipeline_run(now, run))

    def test_is_stalled_pipeline_run_skips_never_started_queued_run_behind_recovered_active_worker(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        waiting_run = {
            "run_id": "run-queued",
            "repo": "owner/django",
            "stage": "PRE_CLEAN",
            "status": "queued",
            "created_at": "2026-03-15T09:25:00+00:00",
            "updated_at": "2026-03-15T09:25:00+00:00",
            "next_retry_at": "",
            "stage_runtime": {},
            "events": [
                {
                    "ts": "2026-03-15T09:25:00+00:00",
                    "level": "info",
                    "message": "Run created for owner/django",
                }
            ],
        }
        blocker_run = {
            "run_id": "run-active",
            "repo": "owner/aspnetcore",
            "stage": "DEPLOY",
            "status": "queued",
            "created_at": "2026-03-15T09:00:00+00:00",
            "updated_at": "2026-03-15T09:59:40+00:00",
            "next_retry_at": "",
            "stage_runtime": {
                "stage": "DEPLOY",
                "attempt_number": 1,
                "attempt_id": "deploy-1",
                "lease_id": "lease-deploy",
                "entered_at": "2026-03-15T09:20:00+00:00",
                "heartbeat_at": "2026-03-15T09:59:30+00:00",
                "progress_seq": 0,
                "trigger_source": "tick",
                "lease_status": "recovered_queued",
                "completion_token": "",
                "last_transition": "",
                "owner_pid": "",
                "subprocess_pid": 54321,
                "recovered_queued_after_restart": True,
            },
        }
        state = {"runs": [blocker_run, waiting_run]}

        with mock.patch.object(
            self.module,
            "is_pid_alive",
            side_effect=lambda pid: int(pid) == 54321,
        ):
            self.assertFalse(self.module.is_stalled_pipeline_run(now, waiting_run, state))

    def test_is_stalled_pipeline_run_respects_recent_nested_stage_runtime_contract(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        run = {
            "run_id": "run-renewed-nested",
            "repo": "owner/repo",
            "stage": "REPORT",
            "status": "queued",
            "updated_at": "2026-03-15T09:20:00+00:00",
            "next_retry_at": "",
            "stage_runtime_contract": {
                "stage": "REPORT",
                "attempt_number": 2,
                "attempt_id": "report-2",
                "lease_id": "lease-renewed",
                "entered_at": "2026-03-15T09:00:00+00:00",
                "heartbeat_at": "2026-03-15T09:59:30+00:00",
                "progress_seq": 4,
                "trigger_source": "tick",
                "lease_status": "renewed",
                "completion_token": "",
                "last_transition": "",
            },
        }

        self.assertFalse(self.module.is_stalled_pipeline_run(now, run))

    def test_is_stalled_pipeline_run_detects_self_iterate_pipeline_stage(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        run = {
            "run_id": "run-self-iterate",
            "repo": "_self_iterate",
            "run_type": "self_iterate_pipeline",
            "stage": "SELF_ITERATE_ANALYZE",
            "status": "queued",
            "updated_at": "2026-03-15T09:20:00+00:00",
            "next_retry_at": "",
        }

        self.assertTrue(self.module.is_stalled_pipeline_run(now, run))

    def test_analyze_stalled_pipeline_run_prefers_dynamic_logic_repair(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        run = {
            "run_id": "run-stalled",
            "repo": "owner/repo",
            "stage": "REPORT",
            "status": "queued",
            "updated_at": "2026-03-15T09:20:00+00:00",
            "next_retry_at": "",
            "artifacts": {},
        }
        dynamic = {
            "repairable": True,
            "issue_key": "report_loop_bug",
            "restart_stage": "REPORT",
            "failure_reason": "REPORT 阶段卡死对应的循环逻辑已修复",
            "repair_note": "watchdog fixed report loop bug and will restart from REPORT",
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=dynamic):
            diagnosis = self.module.analyze_stalled_pipeline_run(now, run)

        self.assertEqual(diagnosis["issue_key"], "report_loop_bug")
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "REPORT")

    def test_analyze_stalled_pipeline_run_skips_when_tick_unhealthy(self):
        now = dt.datetime(2026, 3, 22, 4, 0, tzinfo=dt.timezone.utc)
        run = {
            "run_id": "run-stalled-tick-down",
            "repo": "owner/repo",
            "stage": "REPROVE",
            "status": "queued",
            "updated_at": "2026-03-22T03:20:00+00:00",
            "next_retry_at": "",
            "artifacts": {},
        }
        self.write_tick_heartbeat(
            {
                "ok": False,
                "status": "failed",
                "started_at": "2026-03-22T03:50:00+00:00",
                "heartbeat_at": "2026-03-22T03:59:30+00:00",
                "finished_at": "2026-03-22T03:59:30+00:00",
                "exit_code": 1,
            }
        )

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_stalled_pipeline_run(now, run)

        dynamic_repair.assert_not_called()
        self.assertIsNone(diagnosis)

    def test_analyze_stalled_pipeline_run_recovers_audit_report_transition_stuck(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        report_dir = self.tmp / "reports" / "auto-runs" / "run-audit-stalled"
        vuln_dir = report_dir / "vulns"
        vuln_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / "INDEX.md").write_text("# index\n", encoding="utf-8")
        (report_dir / "STATUS.md").write_text("# status\n", encoding="utf-8")
        (vuln_dir / "VULN-001.md").write_text("# vuln\n", encoding="utf-8")
        run = {
            "run_id": "run-audit-stalled",
            "repo": "owner/repo",
            "stage": "AUDIT",
            "status": "queued",
            "updated_at": "2026-03-15T09:20:00+00:00",
            "next_retry_at": "",
            "artifacts": {"report_dir": str(report_dir)},
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_stalled_pipeline_run(now, run)

        dynamic_repair.assert_not_called()
        self.assertEqual(diagnosis["issue_key"], "audit_report_transition_stuck")
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "REPROVE")
        self.assertIn("INDEX/STATUS/VULN=1", diagnosis["failure_reason"])

    def test_analyze_stalled_pipeline_run_recovers_deploy_healthcheck_transition_stuck(self):
        now = dt.datetime(2026, 3, 22, 4, 0, tzinfo=dt.timezone.utc)
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-deploy-stalled"
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "deploy_receipt.json").write_text(
            json.dumps(
                {
                    "success": True,
                    "service_urls": ["http://127.0.0.1:8030/"],
                    "health_urls": ["http://127.0.0.1:8040/"],
                    "ports": [8030, 8040],
                    "cleanup_cmds": ["docker rm -f doris-all-repair || true"],
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (run_dir / "deploy_shared_verdict_receipt.json").write_text(
            json.dumps(
                {
                    "stage": "DEPLOY",
                    "verdict": "pass",
                    "observed_state": "deploy_verdict_confirmed",
                    "observation_count": 5,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-deploy-stalled",
            "repo": "apache/doris",
            "stage": "DEPLOY",
            "status": "queued",
            "updated_at": "2026-03-22T03:20:00+00:00",
            "next_retry_at": "",
            "artifacts": {"run_dir": str(run_dir)},
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_stalled_pipeline_run(now, run)

        dynamic_repair.assert_not_called()
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "deploy_healthcheck_transition_stuck")
        self.assertEqual(diagnosis["restart_stage"], "HEALTHCHECK")
        self.assertIn("urls=2", diagnosis["failure_reason"])

    def test_analyze_stalled_pipeline_run_retries_recovered_queued_stage_without_live_worker(self):
        now = dt.datetime(2026, 3, 22, 4, 0, tzinfo=dt.timezone.utc)
        run = {
            "run_id": "run-pre-clean-recovered",
            "repo": "vercel/next.js",
            "stage": "PRE_CLEAN",
            "status": "queued",
            "updated_at": "2026-03-22T03:20:00+00:00",
            "next_retry_at": "",
            "stage_runtime": {
                "stage": "PRE_CLEAN",
                "attempt_number": 1,
                "attempt_id": "pre_clean-1",
                "lease_id": "lease-pre-clean",
                "entered_at": "2026-03-22T03:20:00+00:00",
                "heartbeat_at": "2026-03-22T03:20:00+00:00",
                "progress_seq": 0,
                "trigger_source": "tick",
                "lease_status": "recovered_queued",
                "completion_token": "",
                "last_transition": "",
                "owner_pid": "",
                "subprocess_pid": "",
                "recovered_queued_after_restart": True,
            },
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_stalled_pipeline_run(now, run)

        dynamic_repair.assert_not_called()
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "recovered_queued_stage_retry")
        self.assertEqual(diagnosis["restart_stage"], "PRE_CLEAN")
        self.assertIn("recovered_queued", diagnosis["failure_reason"])

    def test_infer_self_iterate_watchdog_recovery_advances_when_stage_artifact_exists(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate"
        run_dir.mkdir(parents=True, exist_ok=True)
        payload = run_dir / "self_iterate_payload.json"
        payload.write_text("{}", encoding="utf-8")
        run = {
            "run_id": "run-self-iterate",
            "repo": "_self_iterate",
            "run_type": "self_iterate_pipeline",
            "stage": "SELF_ITERATE_COLLECT",
            "status": "queued",
            "artifacts": {"self_iterate_payload": str(payload)},
        }

        diagnosis = self.module.infer_self_iterate_watchdog_recovery(run)

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "self_iterate_stage_transition_stuck")
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_ANALYZE")

    def test_infer_self_iterate_watchdog_recovery_requeues_stage_after_codex_unavailable_signal(self):
        run = {
            "run_id": "run-self-iterate-codex",
            "repo": "_self_iterate",
            "run_type": "self_iterate_pipeline",
            "stage": "SELF_ITERATE_EXECUTE",
            "status": "queued",
            "events": [
                {
                    "ts": "2026-03-16T12:00:00+00:00",
                    "level": "warn",
                    "message": "SELF_ITERATE_EXECUTE codex unavailable: title=patch reason_code=codex_exec_timeout failure_reason=timed out",
                }
            ],
            "artifacts": {},
        }

        diagnosis = self.module.infer_self_iterate_watchdog_recovery(run)

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "self_iterate_codex_unavailable")
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_EXECUTE")

    def test_infer_self_iterate_watchdog_recovery_recovers_analysis_artifact_from_last_message(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-analysis-recover"
        run_dir.mkdir(parents=True, exist_ok=True)
        last_message = run_dir / "self_iterate_analysis_last_message.txt"
        analysis = run_dir / "self_iterate_analysis.json"
        last_message.write_text(
            json.dumps({"headline": "recovered", "candidate_actions": [], "compatibility_notes": "ok"}),
            encoding="utf-8",
        )
        run = {
            "run_id": "run-self-iterate-analysis-recover",
            "repo": "_self_iterate",
            "run_type": "self_iterate_pipeline",
            "stage": "SELF_ITERATE_ANALYZE",
            "status": "queued",
            "artifacts": {
                "run_dir": str(run_dir),
                "self_iterate_analysis": str(analysis),
            },
        }

        diagnosis = self.module.infer_self_iterate_watchdog_recovery(run)

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "self_iterate_last_message_artifact_recovered")
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_PLAN")
        self.assertTrue(analysis.exists())
        self.assertEqual(json.loads(analysis.read_text(encoding="utf-8"))["headline"], "recovered")

    def test_infer_self_iterate_watchdog_recovery_detects_pipeline_repairs_schema_mismatch(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-schema"
        run_dir.mkdir(parents=True, exist_ok=True)
        log_path = run_dir / "self_iterate_analysis_codex.log"
        log_path.write_text(
            "=== ./state/watchdog/pipeline_repairs.json exists= True\\n"
            "Traceback (most recent call last):\\n"
            "  File \"<stdin>\", line 16, in <module>\\n"
            "KeyError: slice(-3, None, None)\\n"
            "runs[-3:]\\n",
            encoding="utf-8",
        )
        run = {
            "run_id": "run-self-iterate-schema",
            "repo": "_self_iterate",
            "run_type": "self_iterate_pipeline",
            "stage": "SELF_ITERATE_ANALYZE",
            "status": "queued",
            "artifacts": {"run_dir": str(run_dir)},
            "events": [
                {
                    "ts": "2026-03-17T04:15:00+00:00",
                    "level": "warn",
                    "message": "SELF_ITERATE_ANALYZE codex unavailable: reason_code=codex_exec_nonzero failure_reason=exit -9",
                }
            ],
        }

        diagnosis = self.module.infer_self_iterate_watchdog_recovery(run)

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "self_iterate_watchdog_ledger_schema_mismatch")
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_ANALYZE")
        self.assertIn("pipeline_repairs.json['runs'] 是 dict", diagnosis["failure_reason"])

    def test_infer_self_iterate_watchdog_recovery_marks_execute_as_long_running_stuck(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-execute"
        run_dir.mkdir(parents=True, exist_ok=True)
        plan = run_dir / "self_iterate_plan.json"
        plan.write_text("{}", encoding="utf-8")
        run = {
            "run_id": "run-self-iterate-execute",
            "repo": "_self_iterate",
            "run_type": "self_iterate_pipeline",
            "stage": "SELF_ITERATE_EXECUTE",
            "status": "queued",
            "artifacts": {
                "self_iterate_plan": str(plan),
                "self_iterate_execute": str(run_dir / "self_iterate_execute.json"),
            },
        }

        diagnosis = self.module.infer_self_iterate_watchdog_recovery(run)

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "self_iterate_execute_stuck")
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_EXECUTE")
        self.assertIn("长时间运行未产出结果", diagnosis["failure_reason"])

    def test_analyze_stalled_pipeline_run_recovers_self_iterate_transition_stuck(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-stalled"
        run_dir.mkdir(parents=True, exist_ok=True)
        analysis = run_dir / "self_iterate_analysis.json"
        analysis.write_text("{}", encoding="utf-8")
        run = {
            "run_id": "run-self-iterate-stalled",
            "repo": "_self_iterate",
            "run_type": "self_iterate_pipeline",
            "stage": "SELF_ITERATE_ANALYZE",
            "status": "queued",
            "updated_at": "2026-03-15T09:20:00+00:00",
            "next_retry_at": "",
            "artifacts": {"self_iterate_analysis": str(analysis)},
        }

        diagnosis = self.module.analyze_stalled_pipeline_run(now, run)

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_PLAN")

    def test_analyze_stalled_pipeline_run_recovers_mail_batch_handoff_stuck(self):
        now = dt.datetime(2026, 3, 18, 12, 0, tzinfo=dt.timezone.utc)
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-mail-handoff-stalled"
        receipts_dir = run_dir / "mail_receipts"
        receipts_dir.mkdir(parents=True, exist_ok=True)
        queue_path = run_dir / "mail_queue.json"
        queue_path.write_text(
            json.dumps(
                [
                    {"vuln_id": "VULN-001", "status": "sent"},
                    {"vuln_id": "VULN-002", "status": "sent"},
                ],
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        for vuln_id in ("VULN-001", "VULN-002"):
            (receipts_dir / f"{vuln_id}.json").write_text(
                json.dumps({"ok": True, "vuln_id": vuln_id}, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        run = {
            "run_id": "run-mail-handoff-stalled",
            "repo": "Wei-Shaw/sub2api",
            "run_type": "vuln_pipeline",
            "stage": "SELF_ITERATE_COLLECT",
            "status": "queued",
            "updated_at": "2026-03-16T13:59:50.224114+00:00",
            "next_retry_at": "",
            "stage_runtime": {
                "stage": "REPORT",
                "attempt_number": 1,
                "attempt_id": "report-1",
                "lease_id": "lepdog82ud",
                "entered_at": "2026-03-16T13:54:08.630720+00:00",
                "heartbeat_at": "2026-03-16T13:59:19.413497+00:00",
                "progress_seq": 0,
                "trigger_source": "tick",
                "lease_status": "completed",
                "completion_token": "report-rrkt8j3ijp70",
                "last_transition": "REPORT->WAIT_MAIL_APPROVAL",
            },
            "artifacts": {
                "run_dir": str(run_dir),
                "mail_queue": str(queue_path),
            },
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            diagnosis = self.module.analyze_stalled_pipeline_run(now, run)

        dynamic_repair.assert_not_called()
        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "mail_batch_handoff_stuck")
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_COLLECT")
        self.assertEqual(diagnosis["previous_completed_stage"], "REPORT")
        self.assertEqual(diagnosis["sent_mail_count"], 2)
        self.assertEqual(diagnosis["mail_receipt_count"], 2)

    def test_infer_self_iterate_watchdog_recovery_requeues_report_when_inputs_ready_but_brief_missing(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-report"
        run_dir.mkdir(parents=True, exist_ok=True)
        payload = run_dir / "self_iterate_payload.json"
        verify = run_dir / "self_iterate_verify.json"
        payload.write_text("{}", encoding="utf-8")
        verify.write_text("{}", encoding="utf-8")
        run = {
            "run_id": "run-self-iterate-report",
            "repo": "_self_iterate",
            "run_type": "self_iterate_pipeline",
            "stage": "SELF_ITERATE_REPORT",
            "status": "queued",
            "artifacts": {
                "self_iterate_payload": str(payload),
                "self_iterate_verify": str(verify),
                "self_iterate_brief": str(run_dir / "self_iterate_brief.md"),
            },
        }

        diagnosis = self.module.infer_self_iterate_watchdog_recovery(run)

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "self_iterate_stage_execution_stuck")
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_REPORT")

    def test_infer_self_iterate_watchdog_recovery_requeues_failed_report_finalize_when_brief_exists(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-report-failed"
        run_dir.mkdir(parents=True, exist_ok=True)
        brief = run_dir / "self_iterate_brief.md"
        brief.write_text("done", encoding="utf-8")
        run = {
            "run_id": "run-self-iterate-report-failed",
            "repo": "_self_iterate",
            "run_type": "self_iterate_pipeline",
            "stage": "FAILED",
            "status": "failed",
            "last_error": "SELF_ITERATE_REPORT 异常：KeyError: 'self_iterate_report'",
            "artifacts": {
                "self_iterate_brief": str(brief),
            },
        }

        diagnosis = self.module.infer_self_iterate_watchdog_recovery(run)

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "self_iterate_report_finalize_failed")
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_REPORT")
        self.assertIn("收尾记账失败", diagnosis["failure_reason"])

    def test_infer_self_iterate_watchdog_recovery_advances_failed_execute_when_artifact_exists(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-execute-failed"
        run_dir.mkdir(parents=True, exist_ok=True)
        execute = run_dir / "self_iterate_execute.json"
        execute.write_text("{}", encoding="utf-8")
        run = {
            "run_id": "run-self-iterate-execute-failed",
            "repo": "_self_iterate",
            "run_type": "self_iterate_pipeline",
            "stage": "FAILED",
            "status": "failed",
            "last_error": "SELF_ITERATE_EXECUTE 异常：post-commit bookkeeping mismatch",
            "artifacts": {
                "self_iterate_execute": str(execute),
            },
        }

        diagnosis = self.module.infer_self_iterate_watchdog_recovery(run)

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "self_iterate_failed_stage_artifact_ready")
        self.assertEqual(diagnosis["restart_stage"], "SELF_ITERATE_VERIFY")

    def test_find_watchdog_brief_attachment_prefers_existing_self_iterate_brief(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-done"
        run_dir.mkdir(parents=True, exist_ok=True)
        brief = run_dir / "self_iterate_brief.md"
        brief.write_text("brief", encoding="utf-8")
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-self-iterate-done",
                        "repo": "_self_iterate",
                        "artifacts": {"self_iterate_brief": str(brief)},
                    }
                ]
            }
        )
        report = {
            "pipeline_repair_receipt": {
                "repaired_run_ids": ["run-self-iterate-done"],
                "checked_run_ids": [],
                "candidate_run_ids": [],
                "active_repo_blocked_run_ids": [],
                "checked_but_skipped_run_ids": [],
            }
        }

        result = self.module.find_watchdog_brief_attachment(report)

        self.assertEqual(
            result,
            {
                "run_id": "run-self-iterate-done",
                "path": str(brief.resolve()),
            },
        )

    def test_build_watchdog_intervention_brief_includes_diagnosis_actions_and_attachment_state(self):
        report = {
            "proton_ok": True,
            "vuln_tick_ok": False,
            "vuln_tick_reason": "tick 心跳缺失",
            "pipeline_repair_receipt": {
                "diagnosis_records": [
                    {
                        "run_id": "run-self-iterate-done",
                        "issue_key": "self_iterate_report_finalize_failed",
                        "failure_class": "none",
                    }
                ],
                "repaired_run_ids": ["run-self-iterate-done"],
            },
        }
        repairs = {"vuln_tick": ["kickstarted com.silas.vuln.pipeline.tick"], "pipeline": ["restarted run-self-iterate-done from SELF_ITERATE_REPORT"], "proton": []}

        with mock.patch.object(
            self.module,
            "find_watchdog_brief_attachment",
            return_value={"run_id": "run-self-iterate-done", "path": "/tmp/self_iterate_brief.md"},
        ):
            text = self.module.build_watchdog_intervention_brief(report, repairs, [])

        self.assertIn("watchdog 介入简报", text)
        self.assertIn("当前诊断:", text)
        self.assertIn("vuln_tick: tick 心跳缺失", text)
        self.assertIn("pipeline: run-self-iterate-done | self_iterate_report_finalize_failed", text)
        self.assertIn("已做动作:", text)
        self.assertIn("vuln_tick: kickstarted com.silas.vuln.pipeline.tick", text)
        self.assertIn("简报/附件: 有（run_id=run-self-iterate-done，文件=self_iterate_brief.md）", text)

    def test_has_noteworthy_watchdog_brief_signal_ignores_service_repairs_only(self):
        report = {
            "proton_ok": False,
            "vuln_tick_ok": True,
            "pipeline_repair_receipt": {
                "diagnosis_records": [],
                "repaired_run_ids": [],
                "issue_keys_seen": [],
            },
        }
        repairs = {"proton": ["kickstarted com.silas.protonmail.check.daily"], "vuln_tick": [], "pipeline": []}

        self.assertFalse(self.module.has_noteworthy_watchdog_brief_signal(report, repairs, []))

    def test_has_noteworthy_watchdog_brief_signal_accepts_threshold_alerts(self):
        report = {
            "proton_ok": False,
            "vuln_tick_ok": True,
            "pipeline_repair_receipt": {
                "diagnosis_records": [],
                "repaired_run_ids": [],
                "issue_keys_seen": [],
            },
        }
        repairs = {"proton": ["kickstarted com.silas.protonmail.check.daily"], "vuln_tick": [], "pipeline": []}
        alerts = ["watchdog 告警：`proton` 连续 10 次巡检后仍未恢复成功。"]

        self.assertTrue(self.module.has_noteworthy_watchdog_brief_signal(report, repairs, alerts))

    def test_has_noteworthy_watchdog_brief_signal_ignores_diagnosis_only_pipeline_scans(self):
        report = {
            "proton_ok": True,
            "vuln_tick_ok": True,
            "pipeline_repair_receipt": {
                "diagnosis_records": [
                    {
                        "run_id": "run-1",
                        "issue_key": "deploy_stage_exception",
                        "reason_code": "stage_failed",
                    }
                ],
                "repaired_run_ids": [],
                "issue_keys_seen": ["deploy_stage_exception"],
            },
        }
        repairs = {"proton": [], "vuln_tick": [], "pipeline": []}

        self.assertFalse(self.module.has_noteworthy_watchdog_brief_signal(report, repairs, []))

    def test_should_send_watchdog_brief_deduplicates_same_text_within_window(self):
        now = dt.datetime(2026, 3, 26, 4, 0, tzinfo=dt.timezone.utc)

        first = self.module.should_send_watchdog_brief("same brief", now=now)
        second = self.module.should_send_watchdog_brief(
            "same brief",
            now=now + dt.timedelta(minutes=5),
        )
        third = self.module.should_send_watchdog_brief(
            "same brief",
            now=now + dt.timedelta(minutes=31),
        )

        self.assertTrue(first)
        self.assertFalse(second)
        self.assertTrue(third)

    def test_should_send_watchdog_brief_allows_changed_text_within_window(self):
        now = dt.datetime(2026, 3, 26, 4, 0, tzinfo=dt.timezone.utc)

        first = self.module.should_send_watchdog_brief("brief a", now=now)
        second = self.module.should_send_watchdog_brief(
            "brief b",
            now=now + dt.timedelta(minutes=5),
        )

        self.assertTrue(first)
        self.assertTrue(second)

    def test_build_watchdog_pipeline_repair_prompt_mentions_memory_file(self):
        self.module.save_watchdog_memory(
            {
                "latest_self_iterate_duration_reference": {
                    "run_id": "run-a",
                    "total_elapsed_human": "79m 17s",
                }
            }
        )
        run = {
            "run_id": "run-b",
            "repo": "_self_iterate",
            "stage": "FAILED",
            "status": "failed",
            "updated_at": "2026-03-16T17:35:42+00:00",
            "last_error": "boom",
            "events": [],
            "artifacts": {},
        }

        prompt = self.module.build_watchdog_pipeline_repair_prompt(run, trigger="failed")

        self.assertIn(str(self.module.WATCHDOG_MEMORY_FILE), prompt)
        self.assertIn("watchdog memory", prompt)
        self.assertIn("run-a", prompt)

    def test_load_vuln_pipeline_state_prefers_canonical_pipeline_loader(self):
        stale = {
            "runs": [
                {
                    "run_id": "run-prestashop",
                    "repo": "PrestaShop/PrestaShop",
                    "stage": "REPROVE",
                    "status": "queued",
                    "updated_at": "2026-04-11T13:12:03+00:00",
                    "events": [],
                    "artifacts": {},
                }
            ]
        }
        fresh = {
            "runs": [
                {
                    "run_id": "run-prestashop",
                    "repo": "PrestaShop/PrestaShop",
                    "stage": "AUDIT",
                    "status": "running",
                    "updated_at": "2026-04-11T14:02:18+00:00",
                    "events": [],
                    "artifacts": {},
                }
            ]
        }
        self.write_pipeline_state(stale)
        fake_pipeline = mock.Mock()
        fake_pipeline.load_state.return_value = fresh

        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_pipeline):
            loaded = self.module.load_vuln_pipeline_state()

        loaded_run = loaded["runs"][0]
        self.assertEqual(loaded_run["stage"], "AUDIT")
        self.assertEqual(loaded_run["status"], "running")
        self.assertEqual(loaded_run["updated_at"], "2026-04-11T14:02:18+00:00")

    def test_build_watchdog_pipeline_repair_prompt_normalizes_run_from_newer_stage_receipt(self):
        run = self.build_stale_market_submission_run()

        prompt = self.module.build_watchdog_pipeline_repair_prompt(run, trigger="stalled")

        self.assertIn("- FAILED_STAGE: DONE", prompt)
        self.assertIn("- STATUS: done", prompt)

    def test_build_watchdog_pipeline_repair_prompt_refreshes_stale_run_snapshot_from_pipeline_state(self):
        stale_run = {
            "run_id": "run-prestashop",
            "repo": "PrestaShop/PrestaShop",
            "stage": "REPROVE",
            "status": "queued",
            "updated_at": "2026-04-11T13:12:03+00:00",
            "events": [{"ts": "2026-04-11T13:12:03+00:00", "message": "进入阶段 AUDIT attempt=audit-2"}],
            "artifacts": {},
        }
        fresh_state = {
            "runs": [
                {
                    "run_id": "run-prestashop",
                    "repo": "PrestaShop/PrestaShop",
                    "stage": "AUDIT",
                    "status": "running",
                    "updated_at": "2026-04-11T14:02:18+00:00",
                    "events": [{"ts": "2026-04-11T14:02:18+00:00", "message": "AUDIT 完成，候选漏洞=1"}],
                    "artifacts": {},
                }
            ]
        }

        with mock.patch.object(self.module, "load_vuln_pipeline_state", return_value=fresh_state):
            prompt = self.module.build_watchdog_pipeline_repair_prompt(stale_run, trigger="stalled")

        self.assertIn("- FAILED_STAGE: AUDIT", prompt)
        self.assertIn("- STATUS: running", prompt)
        self.assertIn("- UPDATED_AT: 2026-04-11T14:02:18+00:00", prompt)

    def test_load_vuln_pipeline_state_recovers_stale_market_submission_run_to_done(self):
        self.write_pipeline_state({"runs": [self.build_stale_market_submission_run()]})

        state = self.module.load_vuln_pipeline_state()

        loaded = state["runs"][0]
        self.assertEqual(loaded["stage"], "DONE")
        self.assertEqual(loaded["status"], "done")
        self.assertEqual(loaded["failed_stage"], "")
        self.assertEqual(loaded["last_error"], "")

    def test_pipeline_repairs_skips_run_already_completed_by_newer_stage_receipt(self):
        self.write_pipeline_state({"runs": [self.build_stale_market_submission_run()]})

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as repair:
            result = self.module.pipeline_repairs(dt.datetime(2026, 4, 6, 15, 19, tzinfo=dt.timezone.utc))

        repair.assert_not_called()
        self.assertEqual(result["candidate_run_ids"], [])
        self.assertEqual(result["checked_run_ids"], [])

    def test_update_watchdog_memory_with_self_iterate_reference_records_duration_summary(self):
        run_id = "run-self-iterate-done"
        runtime_log = self.tmp / "state" / "runtime_logs" / "vuln_pipeline_run" / "2026" / "03" / "run.jsonl"
        runtime_log.parent.mkdir(parents=True, exist_ok=True)
        runtime_log.write_text(
            "\n".join(
                [
                    json.dumps({"ts": "2026-03-16T16:16:25.400163+00:00", "message": "session started"}, ensure_ascii=False),
                    json.dumps({"ts": "2026-03-16T16:26:37.912099+00:00", "message": "进入阶段 SELF_ITERATE_EXECUTE attempt=self_iterate_execute-1 lease=o3glc7udte"}, ensure_ascii=False),
                    json.dumps({"ts": "2026-03-16T17:05:17.271422+00:00", "message": "watchdog detected a long-running self-iterate execute stage without execute artifact output and re-queued the same stage"}, ensure_ascii=False),
                    json.dumps({"ts": "2026-03-16T17:33:01.342947+00:00", "message": "阶段完成，进入 SELF_ITERATE_VERIFY completion=self_iterate_execute-v8p0dswzdkc0 attempt=self_iterate_execute-1"}, ensure_ascii=False),
                    json.dumps({"ts": "2026-03-16T17:35:42.318241+00:00", "message": "阶段完成，进入 DONE completion=self_iterate_report-3khecxm2aqdy attempt=self_iterate_report-1"}, ensure_ascii=False),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": run_id,
                        "repo": "_self_iterate",
                        "run_type": "self_iterate_pipeline",
                        "stage": "DONE",
                        "status": "done",
                        "created_at": "2026-03-16T16:16:25.370753+00:00",
                        "updated_at": "2026-03-16T17:35:42.318094+00:00",
                        "artifacts": {"runtime_log": str(runtime_log)},
                    }
                ]
            }
        )

        summary = self.module.update_watchdog_memory_with_self_iterate_reference(run_id)
        memory = self.module.load_watchdog_memory()

        self.assertEqual(summary["run_id"], run_id)
        self.assertEqual(summary["total_elapsed_human"], "1h 19m 17s")
        self.assertEqual(summary["execute_elapsed_human"], "1h 6m 23s")
        self.assertEqual(summary["watchdog_requeue_count"], 1)
        self.assertEqual(memory["latest_self_iterate_duration_reference"]["run_id"], run_id)

    def test_self_iterate_transition_candidates_collects_artifact_ready_runs(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-ready"
        run_dir.mkdir(parents=True, exist_ok=True)
        payload = run_dir / "self_iterate_payload.json"
        payload.write_text("{}", encoding="utf-8")
        state = {
            "runs": [
                {
                    "run_id": "run-self-iterate-ready",
                    "repo": "_self_iterate",
                    "run_type": "self_iterate_pipeline",
                    "stage": "SELF_ITERATE_COLLECT",
                    "status": "queued",
                    "artifacts": {"self_iterate_payload": str(payload)},
                }
            ]
        }

        candidates = self.module.self_iterate_transition_candidates(state)

        self.assertEqual([item["run_id"] for item in candidates], ["run-self-iterate-ready"])

    def test_is_stalled_pipeline_run_skips_waiting_and_future_retry_runs(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        waiting_run = {
            "run_id": "run-waiting",
            "repo": "owner/repo",
            "stage": "WAIT_MAIL_APPROVAL",
            "status": "waiting",
            "updated_at": "2026-03-15T08:00:00+00:00",
            "next_retry_at": "",
        }
        retry_run = {
            "run_id": "run-retry",
            "repo": "owner/repo",
            "stage": "REPORT",
            "status": "queued",
            "updated_at": "2026-03-15T08:00:00+00:00",
            "next_retry_at": "2026-03-15T10:10:00+00:00",
        }

        self.assertFalse(self.module.is_stalled_pipeline_run(now, waiting_run))
        self.assertFalse(self.module.is_stalled_pipeline_run(now, retry_run))

    def test_pipeline_repairs_skips_queued_run_waiting_for_active_pipeline_slot(self):
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-active",
                        "repo": "owner/aspnetcore",
                        "stage": "AUDIT",
                        "status": "running",
                        "created_at": "2026-03-15T09:00:00+00:00",
                        "updated_at": "2026-03-15T09:59:40+00:00",
                        "next_retry_at": "",
                        "stage_runtime": {
                            "stage": "AUDIT",
                            "attempt_number": 4,
                            "attempt_id": "audit-4",
                            "lease_id": "lease-audit",
                            "entered_at": "2026-03-15T09:59:40+00:00",
                            "heartbeat_at": "2026-03-15T09:59:40+00:00",
                            "progress_seq": 0,
                            "trigger_source": "tick",
                            "lease_status": "active",
                            "completion_token": "",
                            "last_transition": "",
                        },
                    },
                    {
                        "run_id": "run-queued",
                        "repo": "owner/django",
                        "stage": "DEPLOY",
                        "status": "queued",
                        "created_at": "2026-03-15T09:25:00+00:00",
                        "updated_at": "2026-03-15T09:25:00+00:00",
                        "next_retry_at": "",
                        "stage_runtime": {
                            "stage": "PRE_CLEAN",
                            "attempt_number": 1,
                            "attempt_id": "pre_clean-1",
                            "lease_id": "lease-pre-clean",
                            "entered_at": "2026-03-15T09:24:00+00:00",
                            "heartbeat_at": "2026-03-15T09:24:55+00:00",
                            "progress_seq": 0,
                            "trigger_source": "tick",
                            "lease_status": "completed",
                            "completion_token": "pre-clean-finished",
                            "last_transition": "PRE_CLEAN->DEPLOY",
                        },
                    },
                ]
            }
        )

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            result = self.module.pipeline_repairs(now)

        dynamic_repair.assert_not_called()
        self.assertEqual(result["candidate_run_ids"], [])

    def test_pipeline_repairs_restarts_recovered_queued_stage_without_dynamic_repair(self):
        state = {
            "runs": [
                {
                    "run_id": "run-pre-clean-recovered",
                    "repo": "vercel/next.js",
                    "stage": "PRE_CLEAN",
                    "status": "queued",
                    "updated_at": "2026-03-15T09:20:00+00:00",
                    "last_error": "",
                    "next_retry_at": "",
                    "artifacts": {},
                    "stage_runtime": {
                        "stage": "PRE_CLEAN",
                        "attempt_number": 1,
                        "attempt_id": "pre_clean-1",
                        "lease_id": "lease-pre-clean",
                        "entered_at": "2026-03-15T09:20:00+00:00",
                        "heartbeat_at": "2026-03-15T09:20:00+00:00",
                        "progress_seq": 0,
                        "trigger_source": "tick",
                        "lease_status": "recovered_queued",
                        "completion_token": "",
                        "last_transition": "",
                        "owner_pid": "",
                        "subprocess_pid": "",
                        "recovered_queued_after_restart": True,
                    },
                }
            ]
        }
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)

        with mock.patch.object(self.module, "load_vuln_pipeline_state", return_value=state), mock.patch.object(
            self.module,
            "load_pipeline_repairs",
            return_value={},
        ), mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair") as dynamic_repair:
            with mock.patch.object(
                self.module,
                "restart_pipeline_run",
                return_value="restarted run-pre-clean-recovered from PRE_CLEAN",
            ) as restart:
                result = self.module.pipeline_repairs(now)

        dynamic_repair.assert_not_called()
        restart.assert_called_once_with(
            "run-pre-clean-recovered",
            "PRE_CLEAN",
            "watchdog detected a recovered_queued stage left behind after a restart without a live owner or subprocess and will deterministically retry the same stage",
        )
        self.assertEqual(
            result["actions"],
            (
                [
                    "pipeline: restarted run-pre-clean-recovered from PRE_CLEAN | PRE_CLEAN 在主进程重启后遗留为 recovered_queued 状态，当前没有存活的 owner/subprocess 继续推进，watchdog 将直接重试同阶段（attempt=pre_clean-1）"
                ]
            ),
        )

    def test_extract_json_object_accepts_json_code_fence(self):
        payload = self.module.extract_json_object("""```json\n{\"repairable\": true, \"restart_stage\": \"REPORT\"}\n```""")

        self.assertEqual(payload["restart_stage"], "REPORT")

    def test_attempt_watchdog_pipeline_logic_repair_parses_last_message_json(self):
        run = {
            "run_id": "run-json",
            "repo": "owner/repo",
            "stage": "FAILED",
            "status": "failed",
            "updated_at": "2026-03-15T09:30:00+00:00",
            "last_error": "REPORT 失败：模板渲染崩溃",
            "artifacts": {},
        }
        last_message = self.module.watchdog_repair_last_message_path("run-json")

        fake_module = mock.Mock()
        fake_module.load_config.return_value = {"auto_repair_timeout_seconds": 30}
        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_module), mock.patch.object(
            self.module, "load_vuln_pipeline_cfg", return_value={"auto_repair_timeout_seconds": 30}
        ), mock.patch.object(
            self.module, "pipeline_cmd_env", return_value={"OPENAI_BASE_URL": "http://relay", "BASE_URL": "http://relay"}
        ), mock.patch.object(
            self.module.subprocess, "run"
        ) as subproc_run:
            def fake_run(*args, **kwargs):
                last_message.parent.mkdir(parents=True, exist_ok=True)
                last_message.write_text(
                    "{\"repairable\": true, \"issue_key\": \"logic_bug\", \"reason\": \"fixed\", \"repair_note\": \"patched\", \"restart_stage\": \"REPORT\", \"safety_note\": \"guard-only change keeps normal success path unchanged\", \"validation\": [\"python3 -m unittest tests.test_task_watchdog\"], \"changed_files\": [\"scripts/task_watchdog.py\", \"tests/test_task_watchdog.py\"]}",
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(args[0], 0, "", "")

            subproc_run.side_effect = fake_run
            diagnosis = self.module.attempt_watchdog_pipeline_logic_repair(run, trigger="failed")

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "logic_bug")
        self.assertEqual(diagnosis["restart_stage"], "REPORT")

    def test_attempt_watchdog_pipeline_logic_repair_rejects_repairable_result_without_safety_guards(self):
        run = {
            "run_id": "run-guarded",
            "repo": "owner/repo",
            "stage": "FAILED",
            "status": "failed",
            "updated_at": "2026-03-15T09:30:00+00:00",
            "last_error": "REPORT 失败：模板渲染崩溃",
            "artifacts": {},
        }
        last_message = self.module.watchdog_repair_last_message_path("run-guarded")

        fake_module = mock.Mock()
        fake_module.load_config.return_value = {"auto_repair_timeout_seconds": 30}
        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_module), mock.patch.object(
            self.module, "load_vuln_pipeline_cfg", return_value={"auto_repair_timeout_seconds": 30}
        ), mock.patch.object(
            self.module, "pipeline_cmd_env", return_value={"OPENAI_BASE_URL": "http://relay", "BASE_URL": "http://relay"}
        ), mock.patch.object(
            self.module.subprocess, "run"
        ) as subproc_run:
            def fake_run(*args, **kwargs):
                last_message.parent.mkdir(parents=True, exist_ok=True)
                last_message.write_text(
                    "{\"repairable\": true, \"issue_key\": \"logic_bug\", \"reason\": \"fixed\", \"repair_note\": \"patched\", \"restart_stage\": \"REPORT\", \"changed_files\": [\"state/vuln_pipeline/state.json\"], \"validation\": []}",
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(args[0], 0, "", "")

            subproc_run.side_effect = fake_run
            diagnosis = self.module.attempt_watchdog_pipeline_logic_repair(run, trigger="failed")

        self.assertFalse(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "watchdog_dynamic_repair_guard_rejected")
        self.assertIn("changed_files must be non-empty and limited to scripts/tests", diagnosis["failure_reason"])
        self.assertIn("validation must be non-empty", diagnosis["failure_reason"])
        self.assertIn("safety_note must explain compatibility", diagnosis["failure_reason"])

    def test_attempt_watchdog_pipeline_logic_repair_accepts_workspace_absolute_changed_files(self):
        run = {
            "run_id": "run-absolute-paths",
            "repo": "owner/repo",
            "stage": "FAILED",
            "status": "failed",
            "updated_at": "2026-03-15T09:30:00+00:00",
            "last_error": "DEPLOY 失败：watchdog repair guard rejected",
            "artifacts": {},
        }
        last_message = self.module.watchdog_repair_last_message_path("run-absolute-paths")

        fake_module = mock.Mock()
        fake_module.load_config.return_value = {"auto_repair_timeout_seconds": 30}
        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_module), mock.patch.object(
            self.module, "load_vuln_pipeline_cfg", return_value={"auto_repair_timeout_seconds": 30}
        ), mock.patch.object(
            self.module, "pipeline_cmd_env", return_value={"OPENAI_BASE_URL": "http://relay", "BASE_URL": "http://relay"}
        ), mock.patch.object(
            self.module.subprocess, "run"
        ) as subproc_run:
            def fake_run(*args, **kwargs):
                last_message.parent.mkdir(parents=True, exist_ok=True)
                last_message.write_text(
                    json.dumps(
                        {
                            "repairable": True,
                            "issue_key": "deploy_stage_stall_guard",
                            "reason": "fixed",
                            "repair_note": "patched",
                            "restart_stage": "DEPLOY",
                            "safety_note": "guard-only change keeps normal success path unchanged",
                            "validation": ["python3 -m unittest tests.test_task_watchdog"],
                            "changed_files": [
                                str(self.module.WORKSPACE / "scripts" / "vuln_pipeline.py"),
                                str(self.module.WORKSPACE / "tests" / "test_vuln_pipeline.py"),
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(args[0], 0, "", "")

            subproc_run.side_effect = fake_run
            diagnosis = self.module.attempt_watchdog_pipeline_logic_repair(run, trigger="stalled")

        self.assertTrue(diagnosis["repairable"])
        self.assertEqual(diagnosis["restart_stage"], "DEPLOY")
        self.assertEqual(
            diagnosis["changed_files"],
            ["scripts/vuln_pipeline.py", "tests/test_vuln_pipeline.py"],
        )

    def test_attempt_watchdog_pipeline_logic_repair_returns_nonrepairable_on_exec_failure(self):
        run = {
            "run_id": "run-bad-exec",
            "repo": "owner/repo",
            "stage": "FAILED",
            "status": "failed",
            "updated_at": "2026-03-15T09:30:00+00:00",
            "last_error": "REPORT 失败：模板渲染崩溃",
            "artifacts": {},
        }
        fake_module = mock.Mock()
        fake_module.load_config.return_value = {"auto_repair_timeout_seconds": 30}
        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_module), mock.patch.object(
            self.module, "load_vuln_pipeline_cfg", return_value={"auto_repair_timeout_seconds": 30}
        ), mock.patch.object(
            self.module, "pipeline_cmd_env", return_value={"OPENAI_BASE_URL": "http://relay", "BASE_URL": "http://relay"}
        ), mock.patch.object(
            self.module.subprocess, "run", return_value=subprocess.CompletedProcess(["codex"], 1, "", "boom")
        ):
            diagnosis = self.module.attempt_watchdog_pipeline_logic_repair(run, trigger="failed")

        self.assertFalse(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "watchdog_repair_codex_exec_nonzero")
        self.assertEqual(diagnosis["failure_class"], "unavailable")
        self.assertIn("codex_failure_envelope", diagnosis)
        self.assertEqual(diagnosis["codex_failure_envelope"]["failure_class"], "unavailable")

    def test_attempt_watchdog_pipeline_logic_repair_returns_nonrepairable_when_codex_missing(self):
        run = {
            "run_id": "run-no-codex",
            "repo": "owner/repo",
            "stage": "FAILED",
            "status": "failed",
            "updated_at": "2026-03-15T09:30:00+00:00",
            "last_error": "REPORT 失败：模板渲染崩溃",
            "artifacts": {},
        }
        fake_module = mock.Mock()
        fake_module.load_config.return_value = {"auto_repair_timeout_seconds": 30}
        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_module), mock.patch.object(
            self.module, "load_vuln_pipeline_cfg", return_value={"auto_repair_timeout_seconds": 30}
        ), mock.patch.object(
            self.module, "pipeline_cmd_env", return_value={"OPENAI_BASE_URL": "http://relay", "BASE_URL": "http://relay"}
        ), mock.patch.object(self.module.shutil, "which", return_value=None):
            diagnosis = self.module.attempt_watchdog_pipeline_logic_repair(run, trigger="failed")

        self.assertFalse(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "watchdog_repair_codex_cli_missing")

    def test_attempt_watchdog_pipeline_logic_repair_returns_nonrepairable_when_base_url_missing(self):
        run = {
            "run_id": "run-no-base-url",
            "repo": "owner/repo",
            "stage": "FAILED",
            "status": "failed",
            "updated_at": "2026-03-15T09:30:00+00:00",
            "last_error": "REPORT 失败：模板渲染崩溃",
            "artifacts": {},
        }
        fake_module = mock.Mock()
        fake_module.load_config.return_value = {"auto_repair_timeout_seconds": 30}
        with mock.patch.object(self.module, "load_vuln_pipeline_module", return_value=fake_module), mock.patch.object(
            self.module, "load_vuln_pipeline_cfg", return_value={"auto_repair_timeout_seconds": 30}
        ), mock.patch.object(
            self.module, "pipeline_cmd_env", return_value={}
        ), mock.patch.object(
            self.module.shutil, "which", return_value="/usr/local/bin/codex"
        ):
            diagnosis = self.module.attempt_watchdog_pipeline_logic_repair(run, trigger="failed")

        self.assertFalse(diagnosis["repairable"])
        self.assertEqual(diagnosis["issue_key"], "watchdog_repair_codex_base_url_missing")

    def test_finalize_watchdog_runtime_auto_attaches_known_coverage_fingerprint(self):
        with mock.patch.object(self.module, "runtime_log_finalize_session") as finalize:
            self.module.finalize_watchdog_runtime(
                self.tmp / "watchdog.jsonl",
                "ok",
                "done",
                {"issue_key": "watchdog_repair_codex_cli_missing"},
            )

        extra_meta = finalize.call_args.kwargs["extra_meta"]
        self.assertIn("a9a8d598c481be1a", extra_meta["covered_suggestion_fingerprints"])
        self.assertEqual(extra_meta["covered_by"], "scripts/task_watchdog.py")
        self.assertIn("watchdog codex exec reason-code graceful degradation", extra_meta["implemented_features"])
        self.assertIn("backward-compatible", extra_meta["compatibility_notes"])

    def test_finalize_watchdog_runtime_marks_priority_and_ledger_suggestions_covered(self):
        with mock.patch.object(self.module, "runtime_log_finalize_session") as finalize:
            self.module.finalize_watchdog_runtime(
                self.tmp / "watchdog.jsonl",
                "ok",
                "done",
                {"repair_count": 0},
            )

        extra_meta = finalize.call_args.kwargs["extra_meta"]
        self.assertIn("d1ccb896d57d166f", extra_meta["covered_suggestion_fingerprints"])
        self.assertIn("c2b1a7d893c9f6e3", extra_meta["covered_suggestion_fingerprints"])
        self.assertIn("watchdog latest-failure-first candidate ordering", extra_meta["implemented_features"])
        self.assertIn("watchdog repair ledger consistency audit", extra_meta["implemented_features"])

    def test_pipeline_repairs_restarts_latest_failed_run_when_no_active_run_exists(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-1"
        run_dir.mkdir(parents=True, exist_ok=True)
        vuln_path = run_dir / "vuln-001.md"
        vuln_path.write_text("PoC script: `evidence/poc_vuln_001.py`\n", encoding="utf-8")
        summary_path = run_dir / "reprove_summary.json"
        summary_path.write_text(
            json.dumps(
                {
                    "results": [
                        {
                            "vuln_id": "VULN-001",
                            "title": "demo",
                            "passed": False,
                            "vuln_file": str(vuln_path),
                            "commands": [{"shell": "python3 evidence/poc_vuln_001.py"}],
                            "evidence": ["PoC script: `evidence/poc_vuln_001.py`"],
                            "failure_reasons": ["缺少可执行 PoC 文件"],
                            "output_files": ["evidence/poc_vuln_001.out.txt"],
                        }
                    ]
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-1",
                        "repo": "Wei-Shaw/sub2api",
                        "stage": "FAILED",
                        "status": "failed",
                        "updated_at": "2026-03-15T09:30:00+00:00",
                        "last_error": "REPROVE 失败：没有通过 PoC 实操验证的漏洞",
                        "artifacts": {"reprove_summary": str(summary_path)},
                        "events": [{"ts": "2026-03-15T09:29:00+00:00", "level": "error", "message": "failed"}],
                    }
                ]
            }
        )

        with mock.patch.object(self.module, "restart_pipeline_run", return_value="restarted run-1 from REPROVE") as restart:
            result = self.module.pipeline_repairs(dt.datetime.now(dt.timezone.utc))

        self.assertEqual(result["actions"], ["pipeline: restarted run-1 from REPROVE | VULN-001 命中疑似解析误判（已有运行输出，但 PoC 未被识别）"])
        self.assertEqual(result["repaired_run_ids"], ["run-1"])
        restart.assert_called_once_with(
            "run-1",
            "REPROVE",
            "watchdog detected a likely REPROVE evidence parsing logic issue and restarted the run from REPROVE",
        )
        repair_state = json.loads(self.module.PIPELINE_REPAIR_STATE_FILE.read_text(encoding="utf-8"))
        self.assertIn("run-1", repair_state["runs"])

    def test_pipeline_repairs_skips_when_repo_has_active_run(self):
        summary_path = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-1" / "reprove_summary.json"
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(json.dumps({"results": []}, ensure_ascii=False) + "\n", encoding="utf-8")
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-1",
                        "repo": "Wei-Shaw/sub2api",
                        "stage": "FAILED",
                        "status": "failed",
                        "updated_at": "2026-03-15T09:30:00+00:00",
                        "last_error": "REPROVE 失败：没有通过 PoC 实操验证的漏洞",
                        "artifacts": {"reprove_summary": str(summary_path)},
                        "events": [{"ts": "2026-03-15T09:29:00+00:00", "level": "error", "message": "failed"}],
                    },
                    {
                        "run_id": "run-2",
                        "repo": "Wei-Shaw/sub2api",
                        "stage": "AUDIT",
                        "status": "queued",
                        "updated_at": "2026-03-15T09:31:00+00:00",
                        "last_error": "",
                        "artifacts": {},
                        "events": [],
                    },
                ]
            }
        )

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=None):
            with mock.patch.object(self.module, "restart_pipeline_run") as restart:
                result = self.module.pipeline_repairs(dt.datetime.now(dt.timezone.utc))

        self.assertEqual(result["actions"], [])
        restart.assert_not_called()
        self.assertEqual(result["active_repo_blocked_run_ids"], ["run-1"])
        self.assertIn("run-1", result["checked_but_skipped_run_ids"])
        self.assertIn("run-1", result["checked_run_ids"])
        self.assertIn("generic_failed_run", result["issue_keys_seen"])
        self.assertEqual(result["skip_reasons"]["run-1"]["code"], "active_repo_blocked")

    def test_pipeline_repairs_records_nonrepairable_failed_runs_as_checked(self):
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-generic",
                        "repo": "example/repo",
                        "stage": "FAILED",
                        "status": "failed",
                        "updated_at": "2026-03-15T09:30:00+00:00",
                        "last_error": "REPORT 失败：模板渲染崩溃",
                        "artifacts": {},
                        "events": [{"ts": "2026-03-15T09:29:00+00:00", "level": "error", "message": "failed"}],
                    }
                ]
            }
        )

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=None):
            with mock.patch.object(self.module, "restart_pipeline_run") as restart:
                result = self.module.pipeline_repairs(dt.datetime.now(dt.timezone.utc))

        self.assertEqual(result["actions"], [])
        restart.assert_not_called()
        repair_state = json.loads(self.module.PIPELINE_REPAIR_STATE_FILE.read_text(encoding="utf-8"))
        self.assertEqual(repair_state["runs"]["run-generic"]["action"], "checked: no automatic repair rule matched")
        self.assertFalse(repair_state["runs"]["run-generic"]["repairable"])
        self.assertEqual(result["checked_but_skipped_run_ids"], ["run-generic"])
        self.assertEqual(result["skip_reasons"]["run-generic"]["code"], "checked_no_automatic_repair_rule")

    def test_pipeline_repairs_classifies_missing_diagnosis_as_healthy_terminal_skip(self):
        verify_path = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-verify" / "self_iterate_verify.json"
        execute_path = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-verify" / "self_iterate_execute.json"
        verify_path.parent.mkdir(parents=True, exist_ok=True)
        verify_path.write_text(json.dumps({"ok": True}, ensure_ascii=False) + "\n", encoding="utf-8")
        execute_path.write_text(
            json.dumps(
                {
                    "gap_bucket": "history_mapping_gap",
                    "gap_bucket_summary": {
                        "primary_bucket": "history_mapping_gap",
                        "bucket_counts": {"history_mapping_gap": 1},
                        "layers": [
                            {
                                "gap_bucket": "history_mapping_gap",
                                "count": 1,
                                "reason_counts": {"alias_only_without_primary_match": 1},
                                "representative_samples": [
                                    {
                                        "fingerprint": "fp-watchdog-gap",
                                        "gap_bucket": "history_mapping_gap",
                                        "blocking_signature": "history_mapping_gap:stage_receipt",
                                    }
                                ],
                                "coverage_drafts": [
                                    {
                                        "fingerprint": "fp-watchdog-gap",
                                        "gap_bucket": "history_mapping_gap",
                                        "proposed_primary_coverage_key": "stage_receipt",
                                        "proposed_template_id": "fallback.stage_receipt",
                                    }
                                ],
                                "blocking_signatures": ["history_mapping_gap:stage_receipt"],
                            }
                        ],
                    },
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-verify",
                        "repo": "_self_iterate",
                        "run_type": "self_iterate_pipeline",
                        "stage": "SELF_ITERATE_VERIFY",
                        "status": "queued",
                        "updated_at": "2026-03-15T09:20:00+00:00",
                        "artifacts": {
                            "self_iterate_verify": str(verify_path),
                            "self_iterate_execute": str(execute_path),
                        },
                        "events": [],
                    }
                ]
            }
        )

        with mock.patch.object(self.module, "analyze_stalled_pipeline_run", return_value=None):
            result = self.module.pipeline_repairs(dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc))

        self.assertEqual(result["checked_run_ids"], ["run-verify"])
        self.assertEqual(result["checked_but_skipped_run_ids"], ["run-verify"])
        self.assertEqual(result["skip_reasons"]["run-verify"]["code"], "healthy_terminal_skip")
        self.assertEqual(result["skip_reasons"]["run-verify"]["classification_family"], "terminal_skip")
        self.assertEqual(result["skip_reasons"]["run-verify"]["stage_runtime_basis"]["terminal_marker"], "current_stage_artifact_present")
        verify_contracts = {
            item["canonical_coverage_key"]: item
            for item in result["skip_reasons"]["run-verify"]["contract_evidence"]
            if isinstance(item, dict) and item.get("canonical_coverage_key")
        }
        self.assertEqual(verify_contracts["shared_verdict_receipt"]["missing_reason"], "shared_verdict_receipt_unavailable")
        self.assertEqual(verify_contracts["self_iterate_stage_artifact_contract"]["source_kind"], "current_stage_artifact")
        self.assertEqual(verify_contracts["self_iterate_stage_artifact_contract"]["fallback_origin"], "self_iterate_verify")
        self.assertEqual(verify_contracts["self_iterate_stage_artifact_contract"]["source_path"], str(verify_path))
        self.assertEqual(result["diagnosis_records"][0]["diagnosis_code"], "healthy_terminal_skip")
        self.assertEqual(result["diagnosis_records"][0]["classification_family"], "terminal_skip")
        diagnosis_contracts = {
            item["canonical_coverage_key"]: item
            for item in result["diagnosis_records"][0]["contract_evidence"]
            if isinstance(item, dict) and item.get("canonical_coverage_key")
        }
        self.assertIn("self_iterate_stage_artifact_contract", diagnosis_contracts)
        self.assertIn(
            "stage_runtime_diagnostic_contract",
            result["skip_reasons"]["run-verify"]["contract_status_summary"]["expected_contract_families"],
        )
        self.assertIn(
            "self_iterate_stage_artifact_contract",
            result["skip_reasons"]["run-verify"]["contract_status_summary"]["present_contract_families"],
        )
        self.assertIn(
            "stage_runtime_diagnostic_contract",
            result["diagnosis_records"][0]["contract_status_summary"]["expected_contract_families"],
        )
        self.assertEqual(
            result["skip_reasons"]["run-verify"]["contract_status_summary"]["gap_bucket"],
            "history_mapping_gap",
        )
        self.assertEqual(
            result["structured_skip_summary"]["gap_bucket"],
            "history_mapping_gap",
        )
        self.assertEqual(
            result["structured_skip_summary"]["gap_bucket_coverage_drafts"][0]["proposed_primary_coverage_key"],
            "stage_receipt",
        )
        self.assertEqual(result["structured_skip_summary"]["terminal_skip_count"], 1)
        self.assertEqual(
            result["diagnosis_records"][0]["diagnosis_basis"]["current_artifact_keys"],
            ["self_iterate_verify"],
        )

    def test_pipeline_repairs_classifies_missing_diagnosis_as_artifact_already_advanced(self):
        report_path = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-advanced" / "self_iterate_report.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps({"ok": True}, ensure_ascii=False) + "\n", encoding="utf-8")
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-advanced",
                        "repo": "_self_iterate",
                        "run_type": "self_iterate_pipeline",
                        "stage": "SELF_ITERATE_VERIFY",
                        "status": "queued",
                        "updated_at": "2026-03-15T09:20:00+00:00",
                        "artifacts": {"self_iterate_report": str(report_path)},
                        "events": [],
                    }
                ]
            }
        )

        with mock.patch.object(self.module, "analyze_stalled_pipeline_run", return_value=None):
            result = self.module.pipeline_repairs(dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc))

        self.assertEqual(result["skip_reasons"]["run-advanced"]["code"], "artifact_already_advanced")
        self.assertEqual(result["skip_reasons"]["run-advanced"]["classification_family"], "artifact_progression_skip")
        self.assertEqual(result["skip_reasons"]["run-advanced"]["stage_runtime_basis"]["terminal_marker"], "advanced_stage_artifact_present")
        advanced_contracts = {
            item["canonical_coverage_key"]: item
            for item in result["skip_reasons"]["run-advanced"]["contract_evidence"]
            if isinstance(item, dict) and item.get("canonical_coverage_key")
        }
        self.assertEqual(advanced_contracts["self_iterate_stage_artifact_contract"]["source_kind"], "advanced_stage_artifact")
        self.assertEqual(advanced_contracts["self_iterate_stage_artifact_contract"]["fallback_origin"], "self_iterate_report")
        self.assertEqual(advanced_contracts["self_iterate_stage_artifact_contract"]["source_path"], str(report_path))
        self.assertEqual(result["diagnosis_records"][0]["diagnosis_code"], "artifact_already_advanced")
        self.assertEqual(result["diagnosis_records"][0]["classification_family"], "artifact_progression_skip")
        self.assertEqual(
            result["diagnosis_records"][0]["diagnosis_basis"]["advanced_artifact_keys"],
            ["self_iterate_report"],
        )

    def test_pipeline_repairs_classifies_missing_diagnosis_as_true_missing_when_no_terminal_evidence(self):
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-missing",
                        "repo": "example/repo",
                        "stage": "REPORT",
                        "status": "queued",
                        "updated_at": "2026-03-15T09:20:00+00:00",
                        "artifacts": {},
                        "events": [],
                    }
                ]
            }
        )

        with mock.patch.object(self.module, "analyze_stalled_pipeline_run", return_value=None):
            result = self.module.pipeline_repairs(dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc))

        self.assertEqual(result["skip_reasons"]["run-missing"]["code"], "true_diagnosis_missing")
        self.assertEqual(result["skip_reasons"]["run-missing"]["classification_family"], "missing_diagnosis")
        self.assertEqual(result["skip_reasons"]["run-missing"]["stage_runtime_basis"]["terminal_marker"], "no_terminal_marker")
        self.assertEqual(result["diagnosis_records"][0]["diagnosis_code"], "true_diagnosis_missing")
        self.assertEqual(result["diagnosis_records"][0]["classification_family"], "missing_diagnosis")
        self.assertEqual(result["structured_skip_summary"]["true_diagnosis_missing_count"], 1)

    def test_pipeline_repairs_exposes_current_stuck_stage_and_previous_completed_contract(self):
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-execute-stuck",
                        "repo": "_self_iterate",
                        "run_type": "self_iterate_pipeline",
                        "stage": "SELF_ITERATE_EXECUTE",
                        "status": "queued",
                        "updated_at": "2026-03-15T09:20:00+00:00",
                        "artifacts": {},
                        "events": [],
                        "stage_runtime": {
                            "stage": "SELF_ITERATE_PLAN",
                            "attempt_number": 1,
                            "attempt_id": "self_iterate_plan-1",
                            "lease_id": "lease-plan",
                            "entered_at": "2026-03-15T09:00:00+00:00",
                            "heartbeat_at": "2026-03-15T09:18:00+00:00",
                            "progress_seq": 4,
                            "trigger_source": "tick",
                            "lease_status": "completed",
                            "completion_token": "plan-finished",
                            "last_transition": "SELF_ITERATE_PLAN->SELF_ITERATE_EXECUTE",
                        },
                    }
                ]
            }
        )

        with mock.patch.object(self.module, "analyze_stalled_pipeline_run", return_value=None):
            result = self.module.pipeline_repairs(dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc))

        detail = result["skip_reasons"]["run-execute-stuck"]
        self.assertEqual(detail["code"], "true_diagnosis_missing")
        self.assertEqual(detail["diagnosed_stage"], "SELF_ITERATE_EXECUTE")
        self.assertEqual(detail["current_stuck_stage"], "SELF_ITERATE_EXECUTE")
        self.assertEqual(detail["previous_completed_stage"], "SELF_ITERATE_PLAN")
        self.assertEqual(detail["previous_completed_stage_runtime_contract"]["stage"], "SELF_ITERATE_PLAN")
        stuck_contracts = {
            item["canonical_coverage_key"]: item
            for item in detail["contract_evidence"]
            if isinstance(item, dict) and item.get("canonical_coverage_key")
        }
        self.assertEqual(stuck_contracts["self_iterate_stage_artifact_contract"]["source_kind"], "missing")
        self.assertEqual(stuck_contracts["self_iterate_stage_artifact_contract"]["attempt_id"], "self_iterate_plan-1")
        self.assertEqual(stuck_contracts["self_iterate_stage_artifact_contract"]["current_stuck_stage"], "SELF_ITERATE_EXECUTE")
        self.assertIn(
            "stage_runtime_diagnostic_contract",
            detail["contract_status_summary"]["expected_contract_families"],
        )
        self.assertIn(
            "self_iterate_stage_artifact_contract",
            detail["contract_status_summary"]["missing_contract_families"],
        )
        self.assertIn(
            "stage_runtime_diagnostic_contract",
            detail["contract_status_summary"]["present_contract_families"],
        )
        self.assertFalse(detail["contract_status_summary"]["mapping_blocked_only"])
        self.assertTrue(detail["contract_status_summary"]["schedulable_contract_present"])
        self.assertEqual(
            detail["stage_runtime_basis"]["previous_completed_stage_runtime_contract"]["last_transition"],
            "SELF_ITERATE_PLAN->SELF_ITERATE_EXECUTE",
        )
        self.assertEqual(result["diagnosis_records"][0]["current_stuck_stage"], "SELF_ITERATE_EXECUTE")
        self.assertEqual(
            result["diagnosis_records"][0]["previous_completed_stage_runtime_contract"]["completion_token"],
            "plan-finished",
        )
        self.assertEqual(
            result["diagnosis_records"][0]["contract_evidence"][1]["previous_completed_stage_runtime_contract"]["completion_token"],
            "plan-finished",
        )
        self.assertEqual(
            result["structured_skip_summary"]["stage_runtime_basis_examples"][0]["contract_status_summary"],
            detail["contract_status_summary"],
        )

    def test_build_watchdog_stage_runtime_basis_accepts_legacy_nested_diagnostic_basis(self):
        stage_runtime_contract = {
            "stage": "SELF_ITERATE_PLAN",
            "attempt_number": 1,
            "attempt_id": "self_iterate_plan-1",
            "lease_id": "lease-plan",
            "entered_at": "2026-03-15T09:00:00+00:00",
            "heartbeat_at": "2026-03-15T09:18:00+00:00",
            "progress_seq": 4,
            "trigger_source": "tick",
            "lease_status": "completed",
            "completion_token": "plan-finished",
            "last_transition": "SELF_ITERATE_PLAN->SELF_ITERATE_EXECUTE",
        }
        basis = self.module.build_watchdog_stage_runtime_basis(
            {
                "run_id": "run-execute-stuck",
                "run_type": "self_iterate_pipeline",
                "stage": "SELF_ITERATE_EXECUTE",
                "status": "queued",
            },
            code="true_diagnosis_missing",
            diagnosis_basis={
                "stage_runtime_basis": {
                    "stage": "SELF_ITERATE_EXECUTE",
                    "diagnosed_stage": "SELF_ITERATE_EXECUTE",
                    "current_stuck_stage": "SELF_ITERATE_EXECUTE",
                    "previous_completed_stage": "SELF_ITERATE_PLAN",
                    "previous_completion_token": "plan-finished",
                    "stage_runtime_contract": stage_runtime_contract,
                    "previous_completed_stage_runtime_contract": stage_runtime_contract,
                }
            },
        )

        self.assertEqual(basis["diagnosed_stage"], "SELF_ITERATE_EXECUTE")
        self.assertEqual(basis["current_stuck_stage"], "SELF_ITERATE_EXECUTE")
        self.assertEqual(basis["previous_completed_stage"], "SELF_ITERATE_PLAN")
        self.assertEqual(basis["completion_token"], "plan-finished")
        self.assertEqual(basis["stage_runtime_contract"]["lease_id"], "lease-plan")
        self.assertEqual(
            basis["previous_completed_stage_runtime_contract"]["last_transition"],
            "SELF_ITERATE_PLAN->SELF_ITERATE_EXECUTE",
        )
        self.assertIn(
            "stage_runtime_diagnostic_contract",
            basis["contract_status_summary"]["expected_contract_families"],
        )
        self.assertIn(
            "stage_runtime_diagnostic_contract",
            basis["contract_status_summary"]["present_contract_families"],
        )
        self.assertEqual(basis["contract_status_summary"]["missing_contract_families"], [])
        self.assertFalse(basis["contract_status_summary"]["mapping_blocked_only"])
        self.assertTrue(basis["contract_status_summary"]["schedulable_contract_present"])

    def test_pipeline_repairs_restarts_run_after_dynamic_logic_repair(self):
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-dynamic",
                        "repo": "example/repo",
                        "stage": "FAILED",
                        "status": "failed",
                        "updated_at": "2026-03-15T09:30:00+00:00",
                        "last_error": "REPORT 失败：模板渲染崩溃",
                        "artifacts": {},
                        "events": [{"ts": "2026-03-15T09:29:00+00:00", "level": "error", "message": "failed"}],
                    }
                ]
            }
        )
        diagnosis = {
            "repairable": True,
            "issue_key": "report_template_logic_bug",
            "restart_stage": "REPORT",
            "failure_reason": "REPORT 模板逻辑错误已修复",
            "repair_note": "watchdog fixed report template logic and will restart from REPORT",
            "watchdog_repair_policy": "requeue_same_stage_for_watchdog_repair",
            "stdout_tail": "stdout tail",
            "stderr_tail": "stderr tail",
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=diagnosis):
            with mock.patch.object(self.module, "restart_pipeline_run", return_value="restarted run-dynamic from REPORT") as restart:
                result = self.module.pipeline_repairs(dt.datetime.now(dt.timezone.utc))

        self.assertEqual(result["actions"], ["pipeline: restarted run-dynamic from REPORT | REPORT 模板逻辑错误已修复"])
        restart.assert_called_once_with(
            "run-dynamic",
            "REPORT",
            "watchdog fixed report template logic and will restart from REPORT",
        )
        receipt_path = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-dynamic" / "report_failure_receipt.json"
        self.assertTrue(receipt_path.exists())
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(receipt["stage"], "REPORT")
        self.assertEqual(receipt["restart_stage"], "REPORT")
        self.assertEqual(receipt["watchdog_repair_policy"], "requeue_same_stage_for_watchdog_repair")
        self.assertEqual(receipt["stdout_tail"], "stdout tail")
        self.assertEqual(receipt["artifact_sources"]["failure_receipt_path"]["source_kind"], "failure_receipt")
        self.assertEqual(receipt["schedulable_contract"]["next_stage"], "REPORT")
        self.assertTrue(result["diagnosis_records"][0]["contract_status_summary"]["schedulable_contract_present"])
        repair_state = json.loads(self.module.PIPELINE_REPAIR_STATE_FILE.read_text(encoding="utf-8"))
        self.assertTrue(repair_state["runs"]["run-dynamic"]["repairable"])

    def test_pipeline_repairs_restarts_failed_self_iterate_report_finalize(self):
        run_dir = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-finalize"
        run_dir.mkdir(parents=True, exist_ok=True)
        brief = run_dir / "self_iterate_brief.md"
        brief.write_text("done", encoding="utf-8")
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-self-iterate-finalize",
                        "repo": "_self_iterate",
                        "run_type": "self_iterate_pipeline",
                        "stage": "FAILED",
                        "status": "failed",
                        "updated_at": "2026-03-15T09:30:00+00:00",
                        "last_error": "SELF_ITERATE_REPORT 异常：KeyError: 'self_iterate_report'",
                        "artifacts": {"self_iterate_brief": str(brief)},
                        "events": [{"ts": "2026-03-15T09:29:00+00:00", "level": "error", "message": "阶段失败：SELF_ITERATE_REPORT 异常：KeyError: 'self_iterate_report'"}],
                    }
                ]
            }
        )

        with mock.patch.object(self.module, "restart_pipeline_run", return_value="restarted run-self-iterate-finalize from SELF_ITERATE_REPORT") as restart:
            result = self.module.pipeline_repairs(dt.datetime.now(dt.timezone.utc))

        self.assertEqual(
            result["actions"],
            ["pipeline: restarted run-self-iterate-finalize from SELF_ITERATE_REPORT | SELF_ITERATE_REPORT 已产出报告工件，但收尾记账失败，watchdog 将重排 REPORT 完成收尾"],
        )
        restart.assert_called_once_with(
            "run-self-iterate-finalize",
            "SELF_ITERATE_REPORT",
            "watchdog detected a self-iterate report finalization failure after report artifacts were written and re-queued REPORT for clean completion",
        )

    def test_pipeline_repairs_records_dynamic_nonrepairable_result_as_checked(self):
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-nonrepairable",
                        "repo": "example/repo",
                        "stage": "FAILED",
                        "status": "failed",
                        "updated_at": "2026-03-15T09:30:00+00:00",
                        "last_error": "REPORT 失败：模板渲染崩溃",
                        "stage_runtime": {
                            "stage": "REPORT",
                            "attempt_number": 1,
                            "attempt_id": "report-1",
                            "lease_id": "lease-report",
                            "entered_at": "2026-03-15T09:00:00+00:00",
                            "heartbeat_at": "2026-03-15T09:20:00+00:00",
                            "progress_seq": 7,
                            "trigger_source": "tick",
                            "lease_status": "active",
                            "completion_token": "",
                            "last_transition": "",
                        },
                        "artifacts": {},
                        "events": [{"ts": "2026-03-15T09:29:00+00:00", "level": "error", "message": "failed"}],
                    }
                ]
            }
        )
        diagnosis = {
            "repairable": False,
            "issue_key": "target_project_bug",
            "restart_stage": "",
            "failure_reason": "目标项目自身报错，不属于流水线逻辑问题",
            "repair_note": "",
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=diagnosis):
            with mock.patch.object(self.module, "restart_pipeline_run") as restart:
                result = self.module.pipeline_repairs(dt.datetime.now(dt.timezone.utc))

        self.assertEqual(result["actions"], [])
        self.assertEqual(result["diagnosis_records"][0]["attempt_id"], "report-1")
        self.assertEqual(result["diagnosis_records"][0]["lease_status"], "active")
        restart.assert_not_called()
        repair_state = json.loads(self.module.PIPELINE_REPAIR_STATE_FILE.read_text(encoding="utf-8"))
        self.assertEqual(repair_state["runs"]["run-nonrepairable"]["issue_key"], "target_project_bug")
        self.assertEqual(repair_state["runs"]["run-nonrepairable"]["action"], "checked: no automatic repair rule matched")
        self.assertFalse(repair_state["runs"]["run-nonrepairable"]["repairable"])
        self.assertIn("codex_failure_envelope", repair_state["runs"]["run-nonrepairable"])
        self.assertEqual(repair_state["runs"]["run-nonrepairable"]["codex_failure_envelope"]["failure_class"], "none")
        self.assertEqual(repair_state["runs"]["run-nonrepairable"]["attempt_id"], "report-1")
        self.assertEqual(repair_state["runs"]["run-nonrepairable"]["lease_id"], "lease-report")
        self.assertEqual(repair_state["runs"]["run-nonrepairable"]["lease_status"], "active")
        self.assertEqual(repair_state["runs"]["run-nonrepairable"]["stage_runtime_contract"]["progress_seq"], 7)

    def test_pipeline_repairs_restarts_stalled_run_after_dynamic_logic_repair(self):
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-stalled",
                        "repo": "example/repo",
                        "stage": "REPORT",
                        "status": "queued",
                        "updated_at": "2026-03-15T09:20:00+00:00",
                        "last_error": "",
                        "next_retry_at": "",
                        "artifacts": {},
                        "events": [{"ts": "2026-03-15T09:00:00+00:00", "level": "info", "message": "entered"}],
                    }
                ]
            }
        )
        diagnosis = {
            "repairable": True,
            "issue_key": "report_loop_bug",
            "restart_stage": "REPORT",
            "failure_reason": "REPORT 阶段卡死对应的循环逻辑已修复",
            "repair_note": "watchdog fixed report loop bug and will restart from REPORT",
        }
        now = dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc)

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=diagnosis):
            with mock.patch.object(self.module, "restart_pipeline_run", return_value="restarted run-stalled from REPORT") as restart:
                result = self.module.pipeline_repairs(now)

        self.assertEqual(result["actions"], ["pipeline: restarted run-stalled from REPORT | REPORT 阶段卡死对应的循环逻辑已修复"])
        restart.assert_called_once_with(
            "run-stalled",
            "REPORT",
            "watchdog fixed report loop bug and will restart from REPORT",
        )

    def test_pipeline_repairs_skips_duplicate_signature(self):
        run = {
            "run_id": "run-dup",
            "repo": "example/repo",
            "stage": "FAILED",
            "status": "failed",
            "updated_at": "2026-03-15T09:30:00+00:00",
            "last_error": "REPORT 失败：模板渲染崩溃",
            "artifacts": {},
            "events": [{"ts": "2026-03-15T09:29:00+00:00", "level": "error", "message": "failed"}],
        }
        self.write_pipeline_state(
            {
                "runs": [run]
            }
        )
        diagnosis = {
            "issue_key": "generic_failed_run",
            "repairable": False,
            "restart_stage": "",
            "failure_reason": "REPORT 失败：模板渲染崩溃",
        }
        self.module.save_pipeline_repairs(
            {
                "run-dup": {
                    "signature": self.module.watchdog_repair_signature_for_run(run, diagnosis),
                    "checked_at": "2026-03-15T09:31:00+00:00",
                    "issue_key": "generic_failed_run",
                    "reason": "REPORT 失败：模板渲染崩溃",
                    "action": "checked: no automatic repair rule matched",
                    "repairable": False,
                }
            }
        )

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=None):
            with mock.patch.object(self.module, "restart_pipeline_run") as restart:
                result = self.module.pipeline_repairs(dt.datetime.now(dt.timezone.utc))

        self.assertEqual(result["actions"], [])
        restart.assert_not_called()
        self.assertEqual(result["duplicate_signature_run_ids"], ["run-dup"])
        self.assertEqual(result["checked_but_skipped_run_ids"], ["run-dup"])
        self.assertIn("run-dup", result["checked_run_ids"])
        self.assertEqual(result["issue_keys_seen"], ["generic_failed_run"])
        self.assertEqual(result["skip_reasons"]["run-dup"]["code"], "duplicate_signature")

    def test_pipeline_repairs_stalled_run_rechecks_when_stage_signature_changed(self):
        run = {
            "run_id": "run-stalled",
            "repo": "example/repo",
            "run_type": "self_iterate_pipeline",
            "stage": "SELF_ITERATE_REVIEW",
            "status": "queued",
            "updated_at": "2026-03-15T09:20:00+00:00",
            "last_error": "",
            "next_retry_at": "",
            "artifacts": {},
            "events": [],
            "stage_runtime": {
                "stage": "SELF_ITERATE_COLLECT",
                "attempt_number": 1,
                "attempt_id": "collect-1",
                "lease_id": "lease-1",
                "entered_at": "2026-03-15T08:00:00+00:00",
                "heartbeat_at": "2026-03-15T08:40:00+00:00",
                "progress_seq": 0,
                "trigger_source": "tick",
                "lease_status": "completed",
                "completion_token": "collect-token-1",
                "last_transition": "SELF_ITERATE_COLLECT->SELF_ITERATE_REVIEW",
            },
        }
        old_run = json.loads(json.dumps(run))
        old_run["stage"] = "SELF_ITERATE_COLLECT"
        old_run["stage_runtime"]["last_transition"] = ""
        old_run["stage_runtime"]["completion_token"] = "report-token-old"
        diagnosis = {
            "issue_key": "watchdog_repair_codex_cli_missing",
            "repairable": False,
            "restart_stage": "",
            "failure_reason": "watchdog dynamic repair skipped: codex executable not found",
            "failure_class": "unavailable",
        }
        self.write_pipeline_state({"runs": [run]})
        self.module.save_pipeline_repairs(
            {
                "run-stalled": {
                    "signature": self.module.watchdog_repair_signature_for_run(
                        old_run,
                        diagnosis,
                        stage_runtime_meta=self.module.stage_runtime_diagnostic_meta(
                            old_run,
                            now=dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc),
                        ),
                    ),
                    "checked_at": "2026-03-15T09:31:00+00:00",
                    "issue_key": "watchdog_repair_codex_cli_missing",
                    "reason": "watchdog dynamic repair skipped: codex executable not found",
                    "action": "checked: no automatic repair rule matched",
                    "repairable": False,
                }
            }
        )

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=diagnosis):
            with mock.patch.object(self.module, "restart_pipeline_run") as restart:
                result = self.module.pipeline_repairs(dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc))

        restart.assert_not_called()
        self.assertEqual(result["duplicate_signature_run_ids"], [])
        self.assertEqual(result["checked_run_ids"], ["run-stalled"])
        self.assertEqual(result["checked_but_skipped_run_ids"], ["run-stalled"])
        self.assertEqual(result["issue_keys_seen"], ["watchdog_repair_codex_cli_missing"])
        self.assertEqual(result["skip_reasons"]["run-stalled"]["code"], "checked_no_automatic_repair_rule")

    def test_pipeline_repairs_returns_next_eligible_contract_when_no_repair_candidates(self):
        self.write_pipeline_state({"runs": []})

        result = self.module.pipeline_repairs(dt.datetime.now(dt.timezone.utc))

        contract = result["next_eligible_contract"]
        self.assertIn("next_eligible_at", contract)
        self.assertIn("scan_cost_ms", contract)
        self.assertIn("candidate_run_count", contract)
        self.assertIn("runnable_count", contract)
        self.assertIn("blocked_reason_counts", contract)
        self.assertEqual(contract["candidate_run_count"], 0)
        self.assertEqual(contract["runnable_count"], 0)

    def test_normalize_next_eligible_contract_accepts_top_level_only_payload(self):
        contract = self.module.normalize_next_eligible_contract(
            {
                "next_eligible_at": "",
                "scan_cost_ms": "7",
                "candidate_run_count": "2",
                "runnable_count": "1",
                "blocked_reason_counts": {
                    "waiting_approval": "1",
                },
                "candidate_counts": {
                    "runnable": "1",
                    "waiting_approval": "1",
                    "backoff": "0",
                },
                "next_check_hint": "2026-03-17T10:05:00+00:00",
                "wake_contract": {
                    "wake_source": "approval_event",
                    "recommended_sleep_ms": 60000,
                },
            }
        )

        self.assertEqual(contract["next_eligible_at"], "2026-03-17T10:05:00+00:00")
        self.assertEqual(contract["scan_cost_ms"], 7)
        self.assertEqual(contract["candidate_run_count"], 2)
        self.assertEqual(contract["runnable_count"], 1)
        self.assertEqual(contract["blocked_reason_counts"], {"waiting_approval": 1})
        self.assertEqual(contract["candidate_counts"]["backoff"], 0)
        self.assertEqual(contract["wake_contract"]["wake_source"], "approval_event")

    def test_normalize_next_eligible_contract_accepts_schedulable_contract_only_payload(self):
        contract = self.module.normalize_next_eligible_contract(
            {
                "schedulable_contract": {
                    "contract_kind": "stage_schedulable_contract",
                    "stage": "SELF_ITERATE_EXECUTE",
                    "artifact_key": "self_iterate_execute",
                    "blocking_key": "codex:dependency_capacity_blocked",
                    "dependency_name": "codex",
                    "next_eligible_at": "2026-03-20T04:00:00+00:00",
                    "retry_after_seconds": 180,
                    "wake_source": "retry_timer",
                    "watchdog_repair_policy": "restart_stage_from_watchdog_failure_receipt",
                }
            }
        )

        self.assertEqual(contract["next_eligible_at"], "2026-03-20T04:00:00+00:00")
        self.assertEqual(contract["artifact_key"], "self_iterate_execute")
        self.assertEqual(contract["candidate_run_count"], 0)
        self.assertEqual(contract["runnable_count"], 0)
        self.assertEqual(contract["blocked_reason_counts"], {})

    def test_codex_failure_meta_reads_schedulable_contract_aliases(self):
        meta = self.module.codex_failure_meta(
            {
                "reason_code": self.module.DEPENDENCY_CAPACITY_REASON_CODE,
                "failure_class": self.module.DEPENDENCY_CAPACITY_FAILURE_CLASS,
                "schedulable_contract": {
                    "blocking_key": "codex:dependency_capacity_blocked",
                    "dependency_name": "codex",
                    "next_eligible_at": "2026-03-20T04:00:00+00:00",
                    "retry_after_seconds": 180,
                },
            }
        )

        self.assertEqual(meta["blocking_key"], "codex:dependency_capacity_blocked")
        self.assertEqual(meta["dependency_name"], "codex")
        self.assertEqual(meta["next_eligible_at"], "2026-03-20T04:00:00+00:00")
        self.assertEqual(meta["next_retry_at"], "2026-03-20T04:00:00+00:00")
        self.assertEqual(meta["retry_after_seconds"], 180)

    def test_normalize_next_eligible_contract_merges_missing_schedulable_fields(self):
        contract = self.module.normalize_next_eligible_contract(
            {
                "next_eligible_contract": {
                    "candidate_run_count": 2,
                    "runnable_count": 0,
                    "blocked_reason_counts": {
                        "dependency_capacity_blocked": 2,
                    },
                },
                "schedulable_contract": {
                    "contract_kind": "stage_schedulable_contract",
                    "stage": "SELF_ITERATE_EXECUTE",
                    "artifact_key": "self_iterate_execute",
                    "blocking_key": "codex:dependency_capacity_blocked",
                    "dependency_name": "codex",
                    "next_eligible_at": "2026-03-20T04:00:00+00:00",
                    "retry_after_seconds": 180,
                    "wake_source": "retry_timer",
                    "watchdog_repair_policy": "restart_stage_from_watchdog_failure_receipt",
                },
            }
        )

        self.assertEqual(contract["candidate_run_count"], 2)
        self.assertEqual(contract["runnable_count"], 0)
        self.assertEqual(contract["artifact_key"], "self_iterate_execute")
        self.assertEqual(contract["blocking_key"], "codex:dependency_capacity_blocked")
        self.assertEqual(contract["dependency_name"], "codex")
        self.assertEqual(contract["next_eligible_at"], "2026-03-20T04:00:00+00:00")
        self.assertEqual(contract["retry_after_seconds"], 180)

    def test_normalize_watchdog_failure_receipt_rebuilds_full_schedulable_contract_from_nested_sources(self):
        normalized = self.module.normalize_watchdog_failure_receipt(
            {
                "stage": "SELF_ITERATE_EXECUTE",
                "reason_code": self.module.DEPENDENCY_CAPACITY_REASON_CODE,
                "failure_reason": "quota exceeded",
                "watchdog_receipt_contract": {
                    "stage": "SELF_ITERATE_EXECUTE",
                    "artifact_key": "self_iterate_execute",
                    "reason_code": self.module.DEPENDENCY_CAPACITY_REASON_CODE,
                    "failure_class": self.module.DEPENDENCY_CAPACITY_FAILURE_CLASS,
                    "failure_family": self.module.DEPENDENCY_CAPACITY_FAILURE_CLASS,
                    "failure_reason": "quota exceeded",
                    "watchdog_repair_policy": "restart_stage_from_watchdog_failure_receipt",
                    "restart_stage": "SELF_ITERATE_EXECUTE",
                },
                "source_payload": {
                    "next_stage": "SELF_ITERATE_VERIFY",
                    "input_watermark": "plan-watermark",
                    "consumed_through": "plan-finished",
                    "queue_exhausted": False,
                    "blocking_key": "codex:dependency_capacity_blocked",
                    "dependency_name": "codex",
                    "retry_after_seconds": 180,
                },
                "wake_contract": {
                    "wake_source": self.module.DEPENDENCY_CAPACITY_WAKE_SOURCE,
                    "next_expected_event_ts": "2026-03-20T04:00:00+00:00",
                },
            },
            run={"run_id": "run-1", "repo": "owner/repo", "stage": "FAILED"},
        )

        self.assertEqual(normalized["next_stage"], "SELF_ITERATE_VERIFY")
        self.assertEqual(normalized["input_watermark"], "plan-watermark")
        self.assertEqual(normalized["consumed_through"], "plan-finished")
        self.assertFalse(normalized["queue_exhausted"])
        self.assertEqual(normalized["blocking_key"], "codex:dependency_capacity_blocked")
        self.assertEqual(normalized["dependency_name"], "codex")
        self.assertEqual(normalized["next_eligible_at"], "2026-03-20T04:00:00+00:00")
        self.assertEqual(normalized["retry_after_seconds"], 180)
        self.assertEqual(normalized["artifact_key"], "self_iterate_execute")
        self.assertEqual(normalized["schedulable_contract"]["next_stage"], "SELF_ITERATE_VERIFY")
        self.assertEqual(normalized["schedulable_contract"]["artifact_key"], "self_iterate_execute")
        self.assertEqual(normalized["schedulable_contract"]["restart_stage"], "SELF_ITERATE_EXECUTE")
        self.assertEqual(normalized["schedulable_contract"]["input_watermark"], "plan-watermark")
        self.assertEqual(normalized["schedulable_contract"]["consumed_through"], "plan-finished")
        self.assertFalse(normalized["schedulable_contract"]["queue_exhausted"])
        self.assertEqual(normalized["schedulable_contract"]["wake_source"], self.module.DEPENDENCY_CAPACITY_WAKE_SOURCE)
        self.assertEqual(
            normalized["schedulable_contract"]["watchdog_repair_policy"],
            "restart_stage_from_watchdog_failure_receipt",
        )

    def test_normalize_watchdog_failure_receipt_adds_artifact_source_and_lineage_aliases_when_present(self):
        normalized = self.module.normalize_watchdog_failure_receipt(
            {
                "stage": "SEND_MAIL",
                "reason_code": "send_mail_compose_ref_parse_failure",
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
            },
            run={"run_id": "run-1", "repo": "owner/repo", "stage": "FAILED"},
        )

        self.assertIn("self_iterate_artifact_source_annotation", normalized["coverage_families"])
        self.assertIn("self_iterate_receipt_lineage_handoff", normalized["coverage_families"])
        self.assertIn("self_iterate_artifact_source_annotation", normalized["resolution_coverage_aliases"])
        self.assertIn("self_iterate_receipt_lineage_handoff", normalized["resolution_coverage_aliases"])
        self.assertIn("fallback.self_iterate_artifact_source_annotation", normalized["resolution_template_aliases"])
        self.assertIn("fallback.self_iterate_receipt_lineage_handoff", normalized["resolution_template_aliases"])

    def test_detect_candidate_priority_conflicts_marks_older_same_repo_runs(self):
        conflicts = self.module.detect_candidate_priority_conflicts(
            [
                {
                    "run_id": "run-new",
                    "repo": "example/repo",
                    "updated_at": "2026-03-15T09:31:00+00:00",
                },
                {
                    "run_id": "run-old",
                    "repo": "example/repo",
                    "updated_at": "2026-03-15T09:30:00+00:00",
                },
                {
                    "run_id": "run-other",
                    "repo": "example/other",
                    "updated_at": "2026-03-15T09:29:00+00:00",
                },
            ]
        )

        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]["selected_run_id"], "run-new")
        self.assertEqual(conflicts[0]["deprioritized_run_id"], "run-old")

    def test_pipeline_repairs_logs_candidate_priority_and_ledger_state(self):
        self.write_pipeline_state(
            {
                "runs": [
                    {
                        "run_id": "run-new",
                        "repo": "example/repo",
                        "stage": "FAILED",
                        "status": "failed",
                        "updated_at": "2026-03-15T09:31:00+00:00",
                        "last_error": "REPORT 失败：模板渲染崩溃",
                        "artifacts": {},
                        "events": [{"ts": "2026-03-15T09:31:00+00:00", "level": "error", "message": "failed"}],
                    },
                    {
                        "run_id": "run-old",
                        "repo": "example/repo",
                        "stage": "FAILED",
                        "status": "failed",
                        "updated_at": "2026-03-15T09:30:00+00:00",
                        "last_error": "REPORT 失败：模板渲染崩溃",
                        "artifacts": {},
                        "events": [{"ts": "2026-03-15T09:30:00+00:00", "level": "error", "message": "failed"}],
                    },
                ]
            }
        )
        session = self.tmp / "watchdog-session.jsonl"
        diagnosis = {
            "repairable": False,
            "issue_key": "generic_failed_run",
            "restart_stage": "",
            "failure_reason": "REPORT 失败：模板渲染崩溃",
            "repair_note": "",
        }

        with mock.patch.object(self.module, "attempt_watchdog_pipeline_logic_repair", return_value=diagnosis):
            result = self.module.pipeline_repairs(dt.datetime(2026, 3, 15, 10, 0, tzinfo=dt.timezone.utc), session=session)

        self.assertEqual(result["actions"], [])
        lines = session.read_text(encoding="utf-8").splitlines()
        self.assertTrue(any("watchdog repair candidate order" in line for line in lines))
        self.assertTrue(any("watchdog deprioritized older failed run" in line for line in lines))
        self.assertTrue(any("watchdog repair ledger" in line for line in lines))

    def test_inspect_watchdog_ledger_consistency_detects_stale_aggregate_files(self):
        repair_last = self.module.watchdog_repair_last_message_path("run-123")
        repair_last.parent.mkdir(parents=True, exist_ok=True)
        repair_last.write_text("{\"repairable\": true}\n", encoding="utf-8")
        self.module.PIPELINE_REPAIR_STATE_FILE.write_text(
            json.dumps({"updated_at": "2026-03-15T09:00:00+00:00", "runs": {}}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        (self.module.STATE_DIR / "last_run.json").write_text(
            json.dumps({"finished_at": "2026-03-15T09:00:00+00:00", "repairs": {}}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        stale_time = dt.datetime(2026, 3, 15, 9, 0, tzinfo=dt.timezone.utc).timestamp()
        fresh_time = dt.datetime(2026, 3, 15, 9, 5, tzinfo=dt.timezone.utc).timestamp()
        os.utime(self.module.PIPELINE_REPAIR_STATE_FILE, (stale_time, stale_time))
        os.utime(self.module.STATE_DIR / "last_run.json", (stale_time, stale_time))
        os.utime(repair_last, (fresh_time, fresh_time))

        result = self.module.inspect_watchdog_ledger_consistency()

        self.assertFalse(result["ledger_consistent"])
        self.assertTrue(result["repair_result_written"])
        self.assertIn("聚合账本", "；".join(result["issues"]))

    def test_inspect_watchdog_ledger_consistency_requires_skip_reasons_for_skipped_receipt_runs(self):
        repair_last = self.module.watchdog_repair_last_message_path("run-123")
        repair_last.parent.mkdir(parents=True, exist_ok=True)
        repair_last.write_text("{\"repairable\": false}\n", encoding="utf-8")
        self.module.PIPELINE_REPAIR_STATE_FILE.write_text(
            json.dumps(
                {
                    "updated_at": "2026-03-15T09:05:00+00:00",
                    "runs": {
                        "run-123": {
                            "signature": "generic_failed_run|2026-03-15T09:00:00+00:00|boom",
                            "checked_at": "2026-03-15T09:05:00+00:00",
                            "issue_key": "generic_failed_run",
                            "reason": "boom",
                            "action": "checked: no automatic repair rule matched",
                            "repairable": False,
                        }
                    },
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        (self.module.STATE_DIR / "last_run.json").write_text(
            json.dumps(
                {
                    "finished_at": "2026-03-15T09:05:00+00:00",
                    "repairs": {"pipeline": []},
                    "pipeline_repair_receipt": {
                        "candidate_run_ids": ["run-123"],
                        "checked_run_ids": ["run-123"],
                        "checked_but_skipped_run_ids": ["run-123"],
                        "issue_keys_seen": ["generic_failed_run"],
                    },
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        fresh_time = dt.datetime(2026, 3, 15, 9, 5, tzinfo=dt.timezone.utc).timestamp()
        os.utime(self.module.PIPELINE_REPAIR_STATE_FILE, (fresh_time, fresh_time))
        os.utime(self.module.STATE_DIR / "last_run.json", (fresh_time, fresh_time))
        os.utime(repair_last, (fresh_time, fresh_time))

        result = self.module.inspect_watchdog_ledger_consistency()

        self.assertFalse(result["ledger_consistent"])
        self.assertIn("skip_reasons", "；".join(result["issues"]))

    def test_main_sends_watchdog_intervention_brief_and_attachment(self):
        session = self.tmp / "watchdog-runtime.jsonl"
        self.module.FEISHU_HELPER = self.tmp / "scripts" / "feishu_direct_send.py"
        self.module.FEISHU_HELPER.parent.mkdir(parents=True, exist_ok=True)
        self.module.FEISHU_HELPER.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        attachment_path = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-self-iterate-done" / "self_iterate_brief.md"
        attachment_path.parent.mkdir(parents=True, exist_ok=True)
        attachment_path.write_text("brief", encoding="utf-8")
        pipeline_result = {
            "actions": ["restarted run-self-iterate-done from SELF_ITERATE_REPORT"],
            "candidate_run_ids": ["run-self-iterate-done"],
            "repaired_run_ids": ["run-self-iterate-done"],
            "checked_run_ids": ["run-self-iterate-done"],
            "deprioritized_run_ids": [],
            "duplicate_signature_run_ids": [],
            "active_repo_blocked_run_ids": [],
            "checked_but_skipped_run_ids": [],
            "issue_keys_seen": ["self_iterate_report_finalize_failed"],
            "skip_reasons": {},
            "diagnosis_records": [
                {
                    "run_id": "run-self-iterate-done",
                    "issue_key": "self_iterate_report_finalize_failed",
                    "failure_class": "none",
                }
            ],
            "state_written_at": "2026-03-16T15:00:00+00:00",
            "next_eligible_contract": {
                "next_eligible_at": "2026-03-16T15:05:00+00:00",
                "scan_cost_ms": 7,
                "candidate_run_count": 2,
                "runnable_count": 1,
                "blocked_reason_counts": {
                    "waiting_approval": 1,
                },
                "candidate_counts": {
                    "runnable": 1,
                    "waiting_approval": 1,
                    "backoff": 0,
                    "other_waiting": 0,
                },
                "reason_code": "mixed_blockers",
                "top_blocker": "waiting_approval",
                "next_check_hint": "2026-03-16T15:05:00+00:00",
                "wake_contract": {
                    "wake_source": "approval_event",
                    "recommended_sleep_ms": 60000,
                },
            },
        }
        sent_messages = []
        sent_files = []

        with mock.patch.object(self.module, "create_watchdog_runtime_session", return_value=session), \
             mock.patch.object(self.module, "acquire_lock", return_value=os.open(os.devnull, os.O_RDONLY)), \
             mock.patch.object(self.module, "pipeline_repairs", return_value=pipeline_result), \
             mock.patch.object(self.module, "proton_repairs", return_value=[]), \
             mock.patch.object(self.module, "tick_repairs", return_value=["kickstarted com.silas.vuln.pipeline.tick"]), \
             mock.patch.object(self.module, "proton_healthy", return_value=True), \
             mock.patch.object(self.module, "tick_healthy", return_value=True), \
             mock.patch.object(self.module, "inspect_watchdog_ledger_consistency", return_value={"ledger_consistent": True, "issues": []}), \
             mock.patch.object(self.module, "save_report") as save_report, \
             mock.patch.object(self.module, "load_failure_streaks", return_value={}), \
             mock.patch.object(self.module, "save_failure_streaks"), \
             mock.patch.object(self.module, "update_failure_streak", return_value=None), \
             mock.patch.object(self.module, "find_watchdog_brief_attachment", return_value={"run_id": "run-self-iterate-done", "path": str(attachment_path)}), \
             mock.patch.object(self.module, "send_feishu", side_effect=lambda text: sent_messages.append(text)), \
             mock.patch.object(self.module, "send_feishu_file", side_effect=lambda path: sent_files.append(str(path))):
            exit_code = self.module.main()

        self.assertEqual(exit_code, 0)
        self.assertEqual(len(sent_messages), 1)
        self.assertIn("watchdog 介入简报", sent_messages[0])
        self.assertIn("简报/附件: 有", sent_messages[0])
        self.assertEqual(sent_files, [str(attachment_path)])
        report = save_report.call_args.args[0]
        self.assertEqual(report["next_eligible_at"], "2026-03-16T15:05:00+00:00")
        self.assertEqual(report["scan_cost_ms"], 7)
        self.assertEqual(report["candidate_run_count"], 2)
        self.assertEqual(report["runnable_count"], 1)
        self.assertEqual(
            report["pipeline_repair_receipt"]["coverage_key"],
            "watchdog_pipeline_repair_receipt",
        )
        self.assertIn(
            "pipeline_repair_receipt",
            report["pipeline_repair_receipt"]["coverage_families"],
        )
        self.assertEqual(report["pipeline_repair_receipt"]["next_eligible_contract"]["candidate_run_count"], 2)
        self.assertEqual(report["pipeline_repair_receipt"]["reason_code"], "mixed_blockers")
        self.assertEqual(report["pipeline_repair_receipt"]["wake_contract"]["wake_source"], "approval_event")

    def test_main_watchdogplus_skips_brief_without_repairs_or_alerts(self):
        session = self.tmp / "watchdog-runtime.jsonl"
        sent_messages = []
        pipeline_result = {
            "actions": [],
            "candidate_run_ids": [],
            "repaired_run_ids": [],
            "checked_run_ids": [],
            "deprioritized_run_ids": [],
            "duplicate_signature_run_ids": [],
            "active_repo_blocked_run_ids": [],
            "checked_but_skipped_run_ids": [],
            "issue_keys_seen": [],
            "skip_reasons": {},
            "structured_skip_summary": {},
            "diagnosis_records": [],
            "state_written_at": "2026-03-20T06:30:00+00:00",
        }

        with mock.patch.object(self.module, "create_watchdog_runtime_session", return_value=session), \
             mock.patch.object(self.module, "acquire_lock", return_value=os.open(os.devnull, os.O_RDONLY)), \
             mock.patch.object(self.module, "pipeline_repairs", return_value=pipeline_result), \
             mock.patch.object(self.module, "proton_repairs", return_value=[]), \
             mock.patch.object(self.module, "tick_repairs", return_value=[]), \
             mock.patch.object(self.module, "proton_healthy", return_value=True), \
             mock.patch.object(self.module, "tick_healthy", return_value=True), \
             mock.patch.object(self.module, "inspect_watchdog_ledger_consistency", return_value={"ledger_consistent": True, "issues": []}), \
             mock.patch.object(self.module, "save_report"), \
             mock.patch.object(self.module, "load_failure_streaks", return_value={}), \
             mock.patch.object(self.module, "save_failure_streaks"), \
             mock.patch.object(self.module, "update_failure_streak", return_value=None), \
             mock.patch.object(self.module, "send_feishu", side_effect=lambda text: sent_messages.append(text)), \
             mock.patch.object(self.module, "send_feishu_file"), \
             mock.patch.object(self.module, "find_watchdog_brief_attachment", return_value={}):
            exit_code = self.module.main(["--mode", "watchdogplus"])

        self.assertEqual(exit_code, 0)
        self.assertEqual(sent_messages, [])

    def test_main_skips_duplicate_watchdog_brief_within_dedup_window(self):
        session = self.tmp / "watchdog-runtime.jsonl"
        pipeline_result = {
            "actions": [],
            "candidate_run_ids": [],
            "repaired_run_ids": [],
            "checked_run_ids": [],
            "deprioritized_run_ids": [],
            "duplicate_signature_run_ids": [],
            "active_repo_blocked_run_ids": [],
            "checked_but_skipped_run_ids": [],
            "issue_keys_seen": [],
            "skip_reasons": {},
            "structured_skip_summary": {},
            "diagnosis_records": [],
            "state_written_at": "2026-03-20T06:30:00+00:00",
        }
        sent_messages = []

        with mock.patch.object(self.module, "create_watchdog_runtime_session", return_value=session), \
             mock.patch.object(
                 self.module,
                 "acquire_lock",
                 side_effect=[os.open(os.devnull, os.O_RDONLY), os.open(os.devnull, os.O_RDONLY)],
             ), \
             mock.patch.object(self.module, "pipeline_repairs", return_value=pipeline_result), \
             mock.patch.object(self.module, "proton_repairs", return_value=[]), \
             mock.patch.object(self.module, "tick_repairs", return_value=["kickstarted com.silas.vuln.pipeline.tick"]), \
             mock.patch.object(self.module, "proton_healthy", return_value=True), \
             mock.patch.object(self.module, "tick_healthy", return_value=True), \
             mock.patch.object(self.module, "inspect_watchdog_ledger_consistency", return_value={"ledger_consistent": True, "issues": []}), \
             mock.patch.object(self.module, "save_report"), \
             mock.patch.object(self.module, "load_failure_streaks", return_value={}), \
             mock.patch.object(self.module, "save_failure_streaks"), \
             mock.patch.object(self.module, "update_failure_streak", return_value=None), \
             mock.patch.object(self.module, "find_watchdog_brief_attachment", return_value={}), \
             mock.patch.object(self.module, "send_feishu", side_effect=lambda text: sent_messages.append(text)), \
             mock.patch.object(self.module, "send_feishu_file"):
            first_exit = self.module.main(["--mode", "watchdogplus"])
            second_exit = self.module.main(["--mode", "watchdogplus"])

        self.assertEqual(first_exit, 0)
        self.assertEqual(second_exit, 0)
        self.assertEqual(len(sent_messages), 1)

    def test_resolve_codex_bin_falls_back_to_known_absolute_path(self):
        fallback = "/opt/homebrew/bin/codex"
        if not os.path.exists(fallback):
            self.skipTest(f"{fallback} not present in test environment")

        with mock.patch.object(self.module.shutil, "which", return_value=""):
            resolved = self.module.resolve_codex_bin({"PATH": "/nonexistent"})

        self.assertEqual(resolved, fallback)

    def test_main_mirrors_top_level_only_next_eligible_fields_into_report_receipt(self):
        session = self.tmp / "watchdog-runtime.jsonl"
        pipeline_result = {
            "actions": [],
            "candidate_run_ids": [],
            "repaired_run_ids": [],
            "checked_run_ids": [],
            "deprioritized_run_ids": [],
            "duplicate_signature_run_ids": [],
            "active_repo_blocked_run_ids": [],
            "checked_but_skipped_run_ids": [],
            "issue_keys_seen": [],
            "skip_reasons": {},
            "diagnosis_records": [],
            "state_written_at": "2026-03-17T10:00:00+00:00",
            "next_eligible_at": "",
            "scan_cost_ms": "7",
            "candidate_run_count": "2",
            "runnable_count": "0",
            "blocked_reason_counts": {
                "waiting_approval": "2",
            },
            "candidate_counts": {
                "runnable": "0",
                "waiting_approval": "2",
            },
            "reason_code": "mixed_blockers",
            "top_blocker": "waiting_approval",
            "next_check_hint": "2026-03-17T10:05:00+00:00",
            "wake_contract": {
                "wake_source": "approval_event",
                "recommended_sleep_ms": 60000,
            },
        }

        with mock.patch.object(self.module, "create_watchdog_runtime_session", return_value=session), \
             mock.patch.object(self.module, "acquire_lock", return_value=os.open(os.devnull, os.O_RDONLY)), \
             mock.patch.object(self.module, "pipeline_repairs", return_value=pipeline_result), \
             mock.patch.object(self.module, "proton_repairs", return_value=[]), \
             mock.patch.object(self.module, "tick_repairs", return_value=[]), \
             mock.patch.object(self.module, "proton_healthy", return_value=True), \
             mock.patch.object(self.module, "tick_healthy", return_value=True), \
             mock.patch.object(self.module, "inspect_watchdog_ledger_consistency", return_value={"ledger_consistent": True, "issues": []}), \
             mock.patch.object(self.module, "save_report") as save_report, \
             mock.patch.object(self.module, "load_failure_streaks", return_value={}), \
             mock.patch.object(self.module, "save_failure_streaks"), \
             mock.patch.object(self.module, "update_failure_streak", return_value=None), \
             mock.patch.object(self.module, "find_watchdog_brief_attachment", return_value={}), \
             mock.patch.object(self.module, "send_feishu"), \
             mock.patch.object(self.module, "send_feishu_file"):
            exit_code = self.module.main()

        self.assertEqual(exit_code, 0)
        report = save_report.call_args.args[0]
        self.assertEqual(report["next_eligible_at"], "2026-03-17T10:05:00+00:00")
        self.assertEqual(report["scan_cost_ms"], 7)
        self.assertEqual(report["candidate_run_count"], 2)
        self.assertEqual(report["runnable_count"], 0)
        self.assertEqual(report["blocked_reason_counts"], {"waiting_approval": 2})
        self.assertEqual(report["reason_code"], "mixed_blockers")
        self.assertEqual(report["top_blocker"], "waiting_approval")
        self.assertEqual(report["wake_contract"]["wake_source"], "approval_event")
        self.assertEqual(
            report["pipeline_repair_receipt"]["coverage_key"],
            "watchdog_pipeline_repair_receipt",
        )
        self.assertIn(
            "fallback.pipeline_repair_receipt",
            report["pipeline_repair_receipt"]["template_families"],
        )
        self.assertEqual(report["pipeline_repair_receipt"]["next_eligible_contract"]["candidate_run_count"], 2)
        self.assertEqual(report["pipeline_repair_receipt"]["wake_contract"]["wake_source"], "approval_event")
        self.assertEqual(
            report["pipeline_repair_receipt"]["schedulable_contract"]["artifact_key"],
            "watchdog_pipeline_repair_receipt",
        )
        self.assertEqual(
            report["pipeline_repair_receipt"]["schedulable_contract"]["blocking_key"],
            "waiting_approval",
        )
        self.assertEqual(
            report["pipeline_repair_receipt"]["schedulable_contract"]["next_eligible_at"],
            "2026-03-17T10:05:00+00:00",
        )
        self.assertEqual(
            report["pipeline_repair_receipt"]["schedulable_contract"]["wake_source"],
            "approval_event",
        )
        self.assertIn("restart_stage", report["pipeline_repair_receipt"]["schedulable_contract"])
        self.assertIn(
            "watchdog_repair_policy",
            report["pipeline_repair_receipt"]["schedulable_contract"],
        )
        self.assertEqual(
            report["schedulable_contract"]["artifact_key"],
            "watchdog_pipeline_repair_receipt",
        )

    def test_main_records_lock_wait_receipt_when_top_level_lock_is_busy(self):
        owner_session = self.module.create_watchdog_runtime_session()
        self.assertIsNotNone(owner_session)
        self.module.log_watchdog_runtime(owner_session, "info", "watchdog owner heartbeat")
        lock_fd = self.module.acquire_lock(session=owner_session)
        session = self.tmp / "watchdog-runtime.jsonl"

        try:
            with mock.patch.object(self.module, "create_watchdog_runtime_session", return_value=session), \
                 mock.patch.object(self.module, "save_report") as save_report:
                exit_code = self.module.main()
        finally:
            os.close(lock_fd)

        self.assertEqual(exit_code, 0)
        save_report.assert_not_called()
        parsed = [json.loads(line) for line in session.read_text(encoding="utf-8").splitlines()]
        finished = parsed[-1]["context"]
        self.assertEqual(parsed[-1]["message"], "session finished")
        self.assertEqual(finished["reason_code"], "watchdog_lock_busy")
        self.assertEqual(finished["decision"], "deferred")
        self.assertEqual(finished["skip_reason_family"], "lock_wait")
        self.assertEqual(finished["wake_source"], "watchdog_lock_release")
        self.assertTrue(str(finished["resume_token"]).startswith("task_watchdog:"))
        self.assertEqual(finished["lock_owner_task"], "task_watchdog")
        self.assertEqual(finished["lock_owner_run_id"], owner_session.stem)
        self.assertEqual(finished["lock_owner_session_path"], str(owner_session))
        self.assertTrue(finished["lock_file_mtime"])
        self.assertIsInstance(finished["watchdog_lock_wait_receipt"], dict)
        self.assertEqual(
            finished["watchdog_lock_wait_receipt"]["coverage_key"],
            "watchdog_lock_wait_context",
        )
        self.assertIn(
            "watchdog_lock_wait_receipt",
            finished["watchdog_lock_wait_receipt"]["coverage_families"],
        )
        self.assertEqual(finished["watchdog_lock_wait_receipt"]["lock_owner_run_id"], owner_session.stem)
        self.assertEqual(finished["watchdog_lock_wait_receipt"]["wake_contract"]["wake_source"], "watchdog_lock_release")

    def test_main_does_not_send_feishu_when_no_repairs_and_no_real_alerts(self):
        session = self.tmp / "watchdog-runtime.jsonl"
        pipeline_result = {
            "actions": [],
            "candidate_run_ids": [],
            "repaired_run_ids": [],
            "checked_run_ids": [],
            "deprioritized_run_ids": [],
            "duplicate_signature_run_ids": [],
            "active_repo_blocked_run_ids": [],
            "checked_but_skipped_run_ids": [],
            "issue_keys_seen": [],
            "skip_reasons": {},
            "diagnosis_records": [],
            "state_written_at": "2026-03-17T10:00:00+00:00",
        }

        with mock.patch.object(self.module, "create_watchdog_runtime_session", return_value=session), \
             mock.patch.object(self.module, "acquire_lock", return_value=os.open(os.devnull, os.O_RDONLY)), \
             mock.patch.object(self.module, "pipeline_repairs", return_value=pipeline_result), \
             mock.patch.object(self.module, "proton_repairs", return_value=[]), \
             mock.patch.object(self.module, "tick_repairs", return_value=[]), \
             mock.patch.object(self.module, "proton_healthy", return_value=True), \
             mock.patch.object(self.module, "tick_healthy", return_value=True), \
             mock.patch.object(self.module, "inspect_watchdog_ledger_consistency", return_value={"ledger_consistent": True, "issues": []}), \
             mock.patch.object(self.module, "save_report"), \
             mock.patch.object(self.module, "load_failure_streaks", return_value={}), \
             mock.patch.object(self.module, "save_failure_streaks"), \
             mock.patch.object(self.module, "update_failure_streak", side_effect=[None, None]), \
             mock.patch.object(self.module, "send_feishu") as send_feishu, \
             mock.patch.object(self.module, "send_feishu_file") as send_feishu_file:
            exit_code = self.module.main()

        self.assertEqual(exit_code, 0)
        send_feishu.assert_not_called()
        send_feishu_file.assert_not_called()

    def test_create_watchdog_runtime_session_uses_configured_interval(self):
        os.environ["OPENCLAW_WATCHDOG_INTERVAL_SECONDS"] = "300"
        session_path = self.tmp / "runtime.jsonl"

        try:
            with mock.patch.object(
                self.module,
                "runtime_log_create_session",
                return_value=session_path,
            ) as create_session:
                result = self.module.create_watchdog_runtime_session(mode="watchdog")
        finally:
            os.environ.pop("OPENCLAW_WATCHDOG_INTERVAL_SECONDS", None)

        self.assertEqual(result, session_path)
        self.assertEqual(create_session.call_args.kwargs["meta"]["interval_seconds"], 300)


if __name__ == "__main__":
    unittest.main()
