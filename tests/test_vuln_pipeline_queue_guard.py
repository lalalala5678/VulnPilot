import importlib.util
import io
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load_queue_guard_module():
    spec = importlib.util.spec_from_file_location(
        "vuln_pipeline_queue_guard_under_test",
        ROOT / "scripts" / "vuln_pipeline_queue_guard.py",
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class VulnPipelineQueueGuardTests(unittest.TestCase):
    def setUp(self):
        self.module = load_queue_guard_module()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.module.WORKSPACE = self.tmp
        self.module.STATE_ROOT = self.tmp / "state" / "vuln_pipeline"
        self.module.LOG_PATH = self.module.STATE_ROOT / "queue_guard.log"
        self.module.LOCK_PATH = self.module.STATE_ROOT / ".queue_guard.lock"
        self.module.HEARTBEAT_PATH = self.module.STATE_ROOT / "tick_heartbeat.json"

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_main_with_vp(self, fake_vp):
        original = sys.modules.get("vuln_pipeline")
        sys.modules["vuln_pipeline"] = fake_vp
        try:
            return self.module.main()
        finally:
            if original is None:
                sys.modules.pop("vuln_pipeline", None)
            else:
                sys.modules["vuln_pipeline"] = original

    def test_queue_guard_skips_when_live_tick_owner_exists(self):
        fake_vp = types.SimpleNamespace(
            tick_lock_health_snapshot=lambda: {
                "owner_pid_alive": True,
                "owner_pid": 4242,
                "lock_state": "busy_healthy",
                "payload": {
                    "owner_task": "vuln_pipeline_tick",
                    "run_id": "run-1",
                    "stage": "PRE_CLEAN",
                },
            },
            load_state=mock.Mock(side_effect=AssertionError("load_state should not run when live tick owner exists")),
            load_config=mock.Mock(side_effect=AssertionError("load_config should not run when live tick owner exists")),
            active_runs=mock.Mock(side_effect=AssertionError("active_runs should not run when live tick owner exists")),
            refresh_autonomous_pending_scout=mock.Mock(
                side_effect=AssertionError("refresh_autonomous_pending_scout should not run when live tick owner exists")
            ),
            maybe_auto_approve_latest_scout_target=mock.Mock(
                side_effect=AssertionError("maybe_auto_approve_latest_scout_target should not run when live tick owner exists")
            ),
        )

        with mock.patch.object(self.module, "kickstart_tick") as kickstart_tick:
            rc = self.run_main_with_vp(fake_vp)

        self.assertEqual(rc, 0)
        kickstart_tick.assert_not_called()
        log_lines = self.module.LOG_PATH.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(log_lines), 1)
        self.assertIn("queue_guard noop: live tick owner present", log_lines[0])
        self.assertIn("\"owner_run_id\": \"run-1\"", log_lines[0])

    def test_queue_guard_skips_when_run_forever_heartbeat_is_healthy(self):
        self.module.HEARTBEAT_PATH.parent.mkdir(parents=True, exist_ok=True)
        self.module.HEARTBEAT_PATH.write_text(
            json.dumps(
                {
                    "status": "running",
                    "pid": os.getpid(),
                    "heartbeat_at": self.module.now_utc().isoformat(),
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        fake_vp = types.SimpleNamespace(
            tick_lock_health_snapshot=lambda: {
                "owner_pid_alive": False,
                "owner_pid": None,
                "lock_state": "missing",
                "payload": {},
            },
            load_state=mock.Mock(side_effect=AssertionError("load_state should not run when heartbeat is healthy")),
            load_config=mock.Mock(side_effect=AssertionError("load_config should not run when heartbeat is healthy")),
            active_runs=mock.Mock(side_effect=AssertionError("active_runs should not run when heartbeat is healthy")),
        )

        with mock.patch.object(self.module, "kickstart_tick") as kickstart_tick:
            rc = self.run_main_with_vp(fake_vp)

        self.assertEqual(rc, 0)
        kickstart_tick.assert_not_called()
        log_lines = self.module.LOG_PATH.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(log_lines), 1)
        self.assertIn("queue_guard noop: run-forever heartbeat healthy", log_lines[0])
        self.assertIn("\"heartbeat_pid_alive\": true", log_lines[0].lower())

    def test_queue_guard_kickstarts_when_tick_owner_is_not_live_and_heartbeat_is_stale(self):
        self.module.HEARTBEAT_PATH.parent.mkdir(parents=True, exist_ok=True)
        stale_at = (self.module.now_utc() - self.module.dt.timedelta(minutes=10)).isoformat()
        self.module.HEARTBEAT_PATH.write_text(
            json.dumps(
                {
                    "status": "running",
                    "pid": os.getpid(),
                    "heartbeat_at": stale_at,
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        state = {"_state_dirty": True}
        fake_vp = types.SimpleNamespace(
            tick_lock_health_snapshot=lambda: {
                "owner_pid_alive": False,
                "owner_pid": None,
                "lock_state": "missing",
                "payload": {},
            },
            load_state=lambda: state,
            load_config=lambda: {"any": "value"},
            active_runs=lambda current_state: [],
            refresh_autonomous_pending_scout=lambda current_state: None,
            maybe_auto_approve_latest_scout_target=lambda current_state, cfg: "run-123",
            save_state=mock.Mock(),
            maybe_start_autonomous_target_scout=lambda current_state, cfg: None,
        )

        with mock.patch.object(self.module, "kickstart_tick") as kickstart_tick:
            rc = self.run_main_with_vp(fake_vp)

        self.assertEqual(rc, 0)
        kickstart_tick.assert_called_once()
        fake_vp.save_state.assert_called_once_with(state)
        log_lines = self.module.LOG_PATH.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(log_lines), 1)
        self.assertIn("queue_guard kickstarted tick: no active runs and no legacy scout automation remains", log_lines[0])

    def test_queue_guard_skips_when_target_scout_is_running(self):
        target_scout_dir = self.module.STATE_ROOT / "target_scout"
        target_scout_dir.mkdir(parents=True, exist_ok=True)
        (target_scout_dir / "latest.json").write_text(
            json.dumps(
                {
                    "ts": self.module.now_utc().isoformat(),
                    "run_id": "target-scout:20260421-223428:79875",
                    "phase": "hackerone_scope_summary_start",
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        fake_vp = types.SimpleNamespace(
            tick_lock_health_snapshot=lambda: {
                "owner_pid_alive": False,
                "owner_pid": None,
                "lock_state": "missing",
                "payload": {},
            },
            target_scout_process_active=lambda: True,
            load_state=mock.Mock(side_effect=AssertionError("load_state should not run when target scout is active")),
            load_config=mock.Mock(side_effect=AssertionError("load_config should not run when target scout is active")),
            active_runs=mock.Mock(side_effect=AssertionError("active_runs should not run when target scout is active")),
        )

        with mock.patch.object(self.module, "kickstart_tick") as kickstart_tick:
            rc = self.run_main_with_vp(fake_vp)

        self.assertEqual(rc, 0)
        kickstart_tick.assert_not_called()
        log_lines = self.module.LOG_PATH.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(log_lines), 1)
        self.assertIn("queue_guard noop: target scout already running", log_lines[0])
        self.assertIn("\"latest_run_id\": \"target-scout:20260421-223428:79875\"", log_lines[0])

    def test_log_trims_large_file_and_skips_stdout_without_opt_in(self):
        self.module.LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        self.module.MAX_LOG_BYTES = 256
        self.module.LOG_PATH.write_text("A" * 4096, encoding="utf-8")

        with mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(sys, "stdout", io.StringIO()) as stdout:
            self.module.log("bounded message", sample="value")
            self.assertEqual(stdout.getvalue(), "")

        contents = self.module.LOG_PATH.read_text(encoding="utf-8")
        self.assertIn("bounded message", contents)
        self.assertLess(self.module.LOG_PATH.stat().st_size, 2048)


if __name__ == "__main__":
    unittest.main()
