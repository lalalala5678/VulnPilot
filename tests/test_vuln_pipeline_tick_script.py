import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TICK_SCRIPT = ROOT / "scripts" / "vuln_pipeline_tick.sh"


class VulnPipelineTickScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.workspace = self.tmp / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.fake_pipeline_script = self.workspace / "scripts" / "vuln_pipeline.py"
        self.fake_pipeline_script.parent.mkdir(parents=True, exist_ok=True)
        self.fake_pipeline_script.write_text(
            textwrap.dedent(
                """
                #!/usr/bin/env python3
                import os
                import pathlib

                pathlib.Path(os.environ["OPENCLAW_TICK_TEST_MARKER"]).write_text("tick ok\\n", encoding="utf-8")
                """
            ).strip()
            + "\n",
            encoding="utf-8",
        )
        self.heartbeat_path = self.tmp / "tick_heartbeat.json"
        self.tick_log_path = self.tmp / "tick.log"
        self.marker_path = self.tmp / "tick.marker"

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_tick_script_writes_full_heartbeat_under_zsh(self):
        env = os.environ.copy()
        env.update(
            {
                "OPENCLAW_WORKSPACE": str(self.workspace),
                "OPENCLAW_VULN_PIPELINE_SCRIPT": str(self.fake_pipeline_script),
                "OPENCLAW_VULN_PIPELINE_TICK_HEARTBEAT_PATH": str(self.heartbeat_path),
                "OPENCLAW_VULN_PIPELINE_TICK_LOG_PATH": str(self.tick_log_path),
                "OPENCLAW_VULN_PIPELINE_TICK_HEARTBEAT_INTERVAL_SECONDS": "1",
                "OPENCLAW_TICK_TEST_MARKER": str(self.marker_path),
            }
        )

        completed = subprocess.run(
            ["/bin/zsh", str(TICK_SCRIPT)],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        self.assertNotIn("read-only variable: status", completed.stderr)
        self.assertTrue(self.heartbeat_path.exists())
        payload = json.loads(self.heartbeat_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["status"], "finished")
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["started_at"])
        self.assertTrue(payload["heartbeat_at"])
        self.assertTrue(payload["finished_at"])
        self.assertEqual(self.marker_path.read_text(encoding="utf-8").strip(), "tick ok")


if __name__ == "__main__":
    unittest.main()
