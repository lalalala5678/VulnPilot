import contextlib
import importlib.util
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load_feishu_send_module():
    spec = importlib.util.spec_from_file_location("feishu_direct_send_under_test", ROOT / "scripts" / "feishu_direct_send.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class FeishuDirectSendTests(unittest.TestCase):
    def setUp(self):
        self.module = load_feishu_send_module()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_main_sends_file_message_with_explicit_file_name(self):
        preview = self.tmp / "VULN-001_preview.md"
        preview.write_text("preview body\n", encoding="utf-8")

        with mock.patch.object(self.module, "load_account", return_value={"appId": "x", "appSecret": "y"}):
            with mock.patch.object(self.module, "tenant_access_token", return_value=("https://open.feishu.cn", "token")):
                with mock.patch.object(self.module, "resolve_receive", return_value=("open_id", "ou_test")):
                    with mock.patch.object(self.module, "upload_file", return_value="file-key-1"):
                        with mock.patch.object(self.module, "send_message", return_value={"ok": True}) as send_message:
                            argv = [
                                "feishu_direct_send.py",
                                "--account",
                                "default",
                                "--target",
                                "user:ou_test",
                                "--file",
                                str(preview),
                            ]
                            with mock.patch.object(self.module.sys, "argv", argv):
                                with contextlib.redirect_stdout(io.StringIO()):
                                    self.module.main()

        send_message.assert_called_once()
        content = send_message.call_args.args[5]
        self.assertEqual(content["file_key"], "file-key-1")
        self.assertEqual(content["file_name"], "VULN-001_preview.md")

    def test_script_imports_under_system_python_39(self):
        python39 = Path("/usr/bin/python3")
        if not python39.exists():
            self.skipTest("system python3 not available")

        proc = subprocess.run(
            [str(python39), str(ROOT / "scripts" / "feishu_direct_send.py"), "--help"],
            capture_output=True,
            text=True,
        )

        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        self.assertIn("usage:", proc.stdout.lower())


if __name__ == "__main__":
    unittest.main()
