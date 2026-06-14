import importlib.util
import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "vuln_pipeline_one_shot_guard.py"


class VulnPipelineOneShotGuardTests(unittest.TestCase):
    def test_script_enables_deferred_annotation_evaluation(self):
        source = SCRIPT_PATH.read_text(encoding="utf-8")

        self.assertIn("from __future__ import annotations", source)

    def test_script_imports_successfully(self):
        spec = importlib.util.spec_from_file_location("vuln_pipeline_one_shot_guard_under_test", SCRIPT_PATH)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            spec.loader.exec_module(module)
            module.WORKSPACE = tmp
            module.STATE_DIR = tmp / "state" / "vuln_pipeline"
            module.STATE_FILE = module.STATE_DIR / "state.json"
            module.HEARTBEAT_FILE = module.STATE_DIR / "tick_heartbeat.json"
            module.LOG_FILE = module.STATE_DIR / "one_shot_guard.log"
            module.PIPELINE_SCRIPT = tmp / "scripts" / "vuln_pipeline.py"

        self.assertTrue(callable(module.parse_iso))

    def test_reconcile_failed_run_from_failure_receipt_requeues_repairable_stage(self):
        spec = importlib.util.spec_from_file_location("vuln_pipeline_one_shot_guard_under_test", SCRIPT_PATH)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            spec.loader.exec_module(module)
            module.WORKSPACE = tmp
            module.STATE_DIR = tmp / "state" / "vuln_pipeline"
            module.STATE_FILE = module.STATE_DIR / "state.json"
            module.HEARTBEAT_FILE = module.STATE_DIR / "tick_heartbeat.json"
            module.LOG_FILE = module.STATE_DIR / "one_shot_guard.log"
            module.PIPELINE_SCRIPT = tmp / "scripts" / "vuln_pipeline.py"

            run_dir = module.STATE_DIR / "runs" / "run-1"
            run_dir.mkdir(parents=True, exist_ok=True)
            failure_receipt = run_dir / "send_mail_failure_receipt.json"
            failure_receipt.write_text(
                json.dumps(
                    {
                        "stage": "SEND_MAIL",
                        "repairable": True,
                        "restart_stage": "SEND_MAIL",
                        "watchdog_repair_policy": "requeue_same_stage_for_watchdog_repair",
                        "next_action": "restart:SEND_MAIL",
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            run = {
                "run_id": "run-1",
                "stage": "FAILED",
                "status": "failed",
                "failed_stage": "SEND_MAIL",
                "last_error": "SEND_MAIL failed",
                "artifacts": {"run_dir": str(run_dir)},
            }

            repaired, note = module.reconcile_failed_run_from_failure_receipt(run)

        self.assertTrue(repaired)
        self.assertIn("FAILED->SEND_MAIL", note)
        self.assertEqual(run["stage"], "SEND_MAIL")
        self.assertEqual(run["status"], "queued")
        self.assertEqual(run["failed_stage"], "")
        self.assertEqual(run["last_error"], "")

    def test_reconcile_run_from_pipeline_receipts_fast_forwards_completed_chain(self):
        spec = importlib.util.spec_from_file_location("vuln_pipeline_one_shot_guard_under_test", SCRIPT_PATH)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            spec.loader.exec_module(module)
            module.WORKSPACE = tmp
            module.STATE_DIR = tmp / "state" / "vuln_pipeline"
            module.STATE_FILE = module.STATE_DIR / "state.json"
            module.HEARTBEAT_FILE = module.STATE_DIR / "tick_heartbeat.json"
            module.LOG_FILE = module.STATE_DIR / "one_shot_guard.log"
            module.PIPELINE_SCRIPT = tmp / "scripts" / "vuln_pipeline.py"

            run = {
                "run_id": "run-2",
                "stage": "NOTION_SYNC",
                "status": "queued",
            }
            fake_vp = types.SimpleNamespace(
                recover_run_stage_from_completed_receipts=lambda payload: [
                    {"from_stage": "NOTION_SYNC", "to_stage": "DISCLOSURE_ROUTE"},
                    {"from_stage": "DISCLOSURE_ROUTE", "to_stage": "REPORT"},
                    {"from_stage": "REPORT", "to_stage": "WAIT_MAIL_APPROVAL"},
                ]
                if payload.update({"stage": "WAIT_MAIL_APPROVAL", "status": "waiting"}) is None
                else []
            )

            repaired, note = module.reconcile_run_from_pipeline_receipts(run, fake_vp)

        self.assertTrue(repaired)
        self.assertIn("run-2 receipt-recover", note)
        self.assertIn("NOTION_SYNC->DISCLOSURE_ROUTE", note)
        self.assertIn("REPORT->WAIT_MAIL_APPROVAL", note)
        self.assertEqual(run["stage"], "WAIT_MAIL_APPROVAL")
        self.assertEqual(run["status"], "waiting")

    def test_maybe_repair_prefers_pipeline_receipt_recovery_before_failure_receipt_requeue(self):
        spec = importlib.util.spec_from_file_location("vuln_pipeline_one_shot_guard_under_test", SCRIPT_PATH)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            spec.loader.exec_module(module)
            module.WORKSPACE = tmp
            module.STATE_DIR = tmp / "state" / "vuln_pipeline"
            module.STATE_FILE = module.STATE_DIR / "state.json"
            module.HEARTBEAT_FILE = module.STATE_DIR / "tick_heartbeat.json"
            module.LOG_FILE = module.STATE_DIR / "one_shot_guard.log"
            module.PIPELINE_SCRIPT = tmp / "scripts" / "vuln_pipeline.py"

            run_dir = module.STATE_DIR / "runs" / "run-3"
            run_dir.mkdir(parents=True, exist_ok=True)
            (run_dir / "notion_sync_failure_receipt.json").write_text(
                json.dumps(
                    {
                        "stage": "NOTION_SYNC",
                        "repairable": True,
                        "restart_stage": "DISCLOSURE_ROUTE",
                        "watchdog_repair_policy": "restart_stage_from_watchdog_failure_receipt",
                        "next_action": "restart:DISCLOSURE_ROUTE",
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            state = {
                "runs": [
                    {
                        "run_id": "run-3",
                        "stage": "NOTION_SYNC",
                        "status": "queued",
                        "failed_stage": "",
                        "last_error": "",
                        "artifacts": {"run_dir": str(run_dir)},
                    }
                ]
            }
            module.STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            module.HEARTBEAT_FILE.write_text(
                json.dumps({"heartbeat_at": module.now_utc().isoformat()}, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            fake_vp = types.SimpleNamespace(
                recover_run_stage_from_completed_receipts=lambda payload: [
                    {"from_stage": "NOTION_SYNC", "to_stage": "DISCLOSURE_ROUTE"},
                    {"from_stage": "DISCLOSURE_ROUTE", "to_stage": "WAIT_MAIL_APPROVAL"},
                ]
                if payload.update({"stage": "WAIT_MAIL_APPROVAL", "status": "waiting"}) is None
                else []
            )
            def isolated_save_state(payload):
                payload["updated_at"] = module.now_utc().isoformat()
                module.STATE_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

            with mock.patch.object(module, "tick_running", return_value=True), \
                mock.patch.object(module, "load_vuln_pipeline_module", return_value=fake_vp), \
                mock.patch.object(module, "run_cmd") as run_cmd, \
                mock.patch.object(module, "save_state", side_effect=isolated_save_state):
                run_cmd.return_value = types.SimpleNamespace(returncode=0, stdout="", stderr="")
                module.maybe_repair()

            saved = json.loads(module.STATE_FILE.read_text(encoding="utf-8"))
            saved_run = saved["runs"][0]
            self.assertEqual(saved_run["stage"], "WAIT_MAIL_APPROVAL")
            self.assertEqual(saved_run["status"], "waiting")
            self.assertTrue((run_dir / "notion_sync_failure_receipt.json").exists())
            log_text = module.LOG_FILE.read_text(encoding="utf-8")
            self.assertIn("receipt-recover", log_text)


if __name__ == "__main__":
    unittest.main()
