import importlib.util
import subprocess
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load_proton_send_mail_module():
    spec = importlib.util.spec_from_file_location("proton_send_mail_under_test", ROOT / "scripts" / "proton_send_mail.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class ProtonSendMailTests(unittest.TestCase):
    def setUp(self):
        self.module = load_proton_send_mail_module()

    def test_is_recoverable_mail_navigation_error_is_case_insensitive(self):
        self.assertTrue(
            self.module.is_recoverable_mail_navigation_error(
                "browser navigate failed: page.goto: net::err_aborted at https://mail.proton.me/u/0/inbox"
            )
        )
        self.assertTrue(self.module.is_recoverable_mail_navigation_error("target closed by peer"))

    def test_is_recoverable_browser_runtime_error_matches_browser_missing_signals(self):
        self.assertTrue(self.module.is_recoverable_browser_runtime_error("INVALID_REQUEST: Error: browser not running"))
        self.assertTrue(self.module.is_recoverable_browser_runtime_error("browser tabs failed: Error: gateway timeout after 3000ms"))
        self.assertTrue(self.module.is_recoverable_browser_runtime_error("connect ECONNREFUSED 127.0.0.1:18789"))
        self.assertFalse(self.module.is_recoverable_browser_runtime_error("unexpected selector failure"))

    def test_list_browser_tabs_restarts_runtime_when_browser_missing(self):
        with (
            mock.patch.object(
                self.module,
                "cdp_list_targets",
                side_effect=[
                    RuntimeError("INVALID_REQUEST: Error: browser not running"),
                    [{"type": "page", "url": "https://mail.proton.me/u/0/inbox", "targetId": "target-1"}],
                ],
            ) as cdp_list_targets,
            mock.patch.object(self.module, "restart_browser_runtime") as restart_browser_runtime,
        ):
            tabs = self.module.list_browser_tabs("token", "ws://gateway", "profile")

        self.assertEqual(tabs["tabs"][0]["targetId"], "target-1")
        restart_browser_runtime.assert_called_once_with("profile", "ws://gateway")
        self.assertEqual(cdp_list_targets.call_count, 2)

    def test_open_mail_page_restarts_runtime_when_open_hits_gateway_timeout(self):
        with (
            mock.patch.object(
                self.module,
                "cdp_open_target",
                side_effect=[
                    RuntimeError("browser open failed: Error: gateway timeout after 3000ms"),
                    {"ok": True, "targetId": "opened-target"},
                ],
            ) as cdp_open_target,
            mock.patch.object(self.module, "restart_browser_runtime") as restart_browser_runtime,
        ):
            target_id = self.module.open_mail_page("token", "ws://gateway", "profile")

        self.assertEqual(target_id, "opened-target")
        restart_browser_runtime.assert_called_once_with("profile", "ws://gateway")
        self.assertEqual(cdp_open_target.call_count, 2)

    def test_prepare_mail_target_restarts_runtime_when_focus_reports_browser_missing(self):
        with (
            mock.patch.object(self.module, "get_mail_page_target", return_value="existing-target"),
            mock.patch.object(
                self.module,
                "evaluate",
                side_effect=RuntimeError("INVALID_REQUEST: Error: browser not running"),
            ) as evaluate,
            mock.patch.object(self.module, "restart_browser_runtime") as restart_browser_runtime,
            mock.patch.object(self.module, "open_mail_page", return_value="reopened-target") as open_mail_page,
        ):
            target_id = self.module.prepare_mail_target("token", "ws://gateway", "profile")

        self.assertEqual(target_id, "reopened-target")
        self.assertGreaterEqual(restart_browser_runtime.call_count, 1)
        open_mail_page.assert_called_once_with("token", "ws://gateway", "profile")
        evaluate.assert_called_once()

    def test_restart_browser_runtime_kickstarts_gateway_node_and_browser(self):
        with (
            mock.patch.object(self.module, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")) as run_cmd,
            mock.patch.object(self.module, "cdp_browser_ready", side_effect=[False, False]),
            mock.patch.object(self.module, "wait_for_cdp_browser_ready", side_effect=[False, False]),
            mock.patch.object(self.module.time, "sleep"),
            mock.patch.object(self.module.os, "getuid", return_value=501),
        ):
            self.module.restart_browser_runtime("openclaw", timeout=15)

        self.assertEqual(
            [call.args[0] for call in run_cmd.call_args_list],
            [
                ["launchctl", "kickstart", "-k", "gui/501/ai.openclaw.gateway"],
                ["launchctl", "kickstart", "-k", "gui/501/ai.openclaw.node"],
                ["openclaw", "browser", "start", "--browser-profile", "openclaw"],
            ],
        )

    def test_restart_browser_runtime_treats_start_timeout_as_success_when_cdp_recovers(self):
        with (
            mock.patch.object(
                self.module,
                "run",
                side_effect=[
                    mock.Mock(returncode=0, stdout="", stderr=""),
                    mock.Mock(returncode=0, stdout="", stderr=""),
                    subprocess.TimeoutExpired(cmd=["openclaw", "browser", "start"], timeout=60),
                ],
            ) as run_cmd,
            mock.patch.object(self.module, "wait_for_cdp_browser_ready", side_effect=[False, True]),
            mock.patch.object(self.module.time, "sleep"),
            mock.patch.object(self.module.os, "getuid", return_value=501),
        ):
            self.module.restart_browser_runtime("openclaw", timeout=60)

        self.assertEqual(len(run_cmd.call_args_list), 3)

    def test_prepare_mail_target_reopens_tab_after_err_aborted_navigation(self):
        with (
            mock.patch.object(self.module, "get_mail_page_target", return_value="existing-target"),
            mock.patch.object(self.module, "open_mail_page", return_value="reopened-target") as open_mail_page,
            mock.patch.object(
                self.module,
                "evaluate",
                side_effect=[
                    RuntimeError(
                        "browser navigate failed: Error: INVALID_REQUEST: Error: Error: "
                        "page.goto: net::ERR_ABORTED at https://mail.proton.me/u/0/inbox"
                    ),
                ],
            ) as evaluate,
        ):
            target_id = self.module.prepare_mail_target("token", "ws://gateway", "profile")

        self.assertEqual(target_id, "reopened-target")
        open_mail_page.assert_called_once_with("token", "ws://gateway", "profile")
        self.assertEqual(evaluate.call_count, 1)

    def test_prepare_mail_target_returns_existing_target_when_probe_is_healthy(self):
        with (
            mock.patch.object(self.module, "get_mail_page_target", return_value="existing-target"),
            mock.patch.object(
                self.module,
                "evaluate",
                return_value={"result": {"url": "https://account.proton.me/mail", "title": "Proton Mail：登录"}},
            ) as evaluate,
        ):
            target_id = self.module.prepare_mail_target("token", "ws://gateway", "profile")

        self.assertEqual(target_id, "existing-target")
        evaluate.assert_called_once()

    def test_extract_ref_accepts_numeric_and_alphanumeric_refs(self):
        numeric_snapshot = 'textbox "To" [ref=12]'
        alphanumeric_snapshot = 'button "Send" [ref=f11e9]'
        bracketed_snapshot = '[12] textbox "Recipient"'

        self.assertEqual(self.module.extract_ref(numeric_snapshot, "textbox", ["To"]), "12")
        self.assertEqual(self.module.extract_ref(alphanumeric_snapshot, "button", ["Send"]), "f11e9")
        self.assertEqual(self.module.extract_ref(bracketed_snapshot, "textbox", ["Recipient"]), "12")

    def test_resolve_compose_refs_retries_after_refresh(self):
        snapshots = [
            '\n'.join(
                [
                    '- region "编辑区： 撰写邮件" [ref=e1]:',
                    '  - heading "编辑区： 撰写邮件" [level=1] [ref=e2]',
                ]
            ),
            '\n'.join(
                [
                    '- textbox "到" [ref=e10]',
                    '- textbox "主题" [ref=e11]',
                    '- button "发送" [ref=e12]',
                    '- button "附件" [ref=e13]',
                ]
            ),
        ]

        with (
            mock.patch.object(self.module, "snapshot_text", side_effect=snapshots) as snapshot_text,
            mock.patch.object(self.module, "close_existing_composers") as close_existing,
            mock.patch.object(self.module, "open_compose") as open_compose,
            mock.patch.object(self.module, "wait_ms") as wait_ms,
        ):
            refs = self.module.resolve_compose_refs("token", "ws://gateway", "profile", "target", max_attempts=2)

        self.assertEqual(
            refs,
            {
                "to": "e10",
                "subject": "e11",
                "send": "e12",
                "attach": "e13",
            },
        )
        self.assertEqual(snapshot_text.call_count, 2)
        close_existing.assert_called_once_with("token", "ws://gateway", "profile", "target")
        open_compose.assert_called_once_with("token", "ws://gateway", "profile", "target")
        self.assertGreaterEqual(wait_ms.call_count, 2)

    def test_send_mail_without_attachments_uses_dom_compose_controls_before_ref_fallback(self):
        draft = {
            "to": "security@example.com",
            "subject": "subject",
            "body": "hello body",
            "attachments": [],
        }

        with (
            mock.patch.object(self.module, "load_openclaw_token", return_value="token"),
            mock.patch.object(self.module, "prepare_mail_target", return_value="target"),
            mock.patch.object(self.module, "wait_ms"),
            mock.patch.object(self.module, "ensure_logged_in"),
            mock.patch.object(self.module, "close_existing_composers"),
            mock.patch.object(self.module, "open_compose"),
            mock.patch.object(
                self.module,
                "wait_for_compose_ready",
                return_value={"readiness": {"compose_ready": True}, "missing_required_controls": []},
            ),
            mock.patch.object(self.module, "set_recipient", return_value=True) as set_recipient,
            mock.patch.object(self.module, "verify_recipient", return_value=True),
            mock.patch.object(self.module, "set_subject", return_value=True) as set_subject,
            mock.patch.object(self.module, "set_body"),
            mock.patch.object(self.module, "verify_body", return_value=True),
            mock.patch.object(self.module, "click_send_button", return_value=True) as click_send_button,
            mock.patch.object(
                self.module,
                "resolve_compose_refs",
                side_effect=AssertionError("resolve_compose_refs should not be required for attachment-free send"),
            ),
            mock.patch.object(
                self.module,
                "type_ref",
                side_effect=AssertionError("type_ref fallback should not be required for attachment-free send"),
            ),
            mock.patch.object(
                self.module,
                "click_ref",
                side_effect=AssertionError("click_ref fallback should not be required for attachment-free send"),
            ),
            mock.patch.object(
                self.module,
                "evaluate",
                return_value={"result": {"ok": True, "title": "Proton Mail", "hasUndo": True}},
            ),
        ):
            result = self.module.send_mail(draft, "ws://gateway", "profile", dry_run=False)

        self.assertTrue(result["ok"])
        set_recipient.assert_called_once_with("token", "ws://gateway", "profile", "target", "security@example.com")
        set_subject.assert_called_once_with("token", "ws://gateway", "profile", "target", "subject")
        click_send_button.assert_called_once_with("token", "ws://gateway", "profile", "target")

    def test_build_send_mail_preflight_package_reports_compose_probe_and_input_summary(self):
        draft = {
            "to": "security@example.com",
            "subject": "subject",
            "body": "hello body",
            "attachments": [],
        }
        compose_probe = {
            "readiness": {
                "recipient_ready": True,
                "subject_ready": True,
                "send_ready": True,
                "body_ready": True,
                "attachments_required": False,
                "attachment_ready": False,
                "compose_ready": True,
            },
            "key_control_probe": {
                "recipient": {"available": True},
                "subject": {"available": True},
                "send": {"available": True},
                "body": {"available": True},
                "attachment": {"available": False},
            },
            "missing_required_controls": [],
            "snapshot_excerpt": 'textbox "To" [ref=e1]',
        }

        with (
            mock.patch.object(self.module, "load_openclaw_token", return_value="token"),
            mock.patch.object(self.module, "prepare_mail_target", return_value="target"),
            mock.patch.object(self.module, "wait_ms"),
            mock.patch.object(self.module, "ensure_logged_in"),
            mock.patch.object(self.module, "close_existing_composers"),
            mock.patch.object(self.module, "open_compose"),
            mock.patch.object(self.module, "probe_compose_readiness", return_value=compose_probe),
        ):
            result = self.module.build_send_mail_preflight_package(draft, "ws://gateway", "profile")

        self.assertTrue(result["ok"])
        self.assertEqual(result["adapter_type"], "proton_mail_ui_adapter")
        self.assertEqual(result["browser"]["target_id"], "target")
        self.assertEqual(result["input_summary"]["recipient_domain"], "example.com")
        self.assertEqual(result["compose_readiness"]["compose_ready"], True)
        self.assertIn("mail_send_receipt", result["expected_artifacts"])

    def test_build_send_mail_preflight_package_returns_structured_adapter_failure(self):
        draft = {
            "to": "security@example.com",
            "subject": "subject",
            "body": "hello body",
            "attachments": [],
        }
        compose_probe = {
            "readiness": {
                "recipient_ready": False,
                "subject_ready": True,
                "send_ready": False,
                "body_ready": True,
                "attachments_required": False,
                "attachment_ready": False,
                "compose_ready": False,
            },
            "key_control_probe": {
                "recipient": {"available": False, "fallback_ref": ""},
                "subject": {"available": True, "fallback_ref": "s1"},
                "send": {"available": False, "fallback_ref": ""},
                "body": {"available": True, "fallback_ref": ""},
                "attachment": {"available": False, "fallback_ref": ""},
            },
            "missing_required_controls": ["recipient", "send"],
            "snapshot_excerpt": 'heading "编辑区： 撰写邮件" [ref=e2]',
            "snapshot_error": "",
        }

        with (
            mock.patch.object(self.module, "load_openclaw_token", return_value="token"),
            mock.patch.object(self.module, "prepare_mail_target", return_value="target"),
            mock.patch.object(self.module, "wait_ms"),
            mock.patch.object(self.module, "ensure_logged_in"),
            mock.patch.object(self.module, "close_existing_composers"),
            mock.patch.object(self.module, "open_compose"),
            mock.patch.object(self.module, "probe_compose_readiness", return_value=compose_probe),
        ):
            result = self.module.build_send_mail_preflight_package(draft, "ws://gateway", "profile")

        self.assertFalse(result["ok"])
        self.assertEqual(result["adapter_failure"]["reason_code"], "send_mail_compose_ref_parse_failure")
        self.assertEqual(result["adapter_failure"]["failure_class"], "ui_adapter_failure")
        self.assertTrue(result["adapter_failure"]["repairable"])
        self.assertIn("未能解析 Proton 撰写区域关键控件 ref", result["adapter_failure"]["failure_reason"])

    def test_build_send_mail_preflight_package_wraps_recoverable_navigation_abort_as_adapter_failure(self):
        draft = {
            "to": "security@example.com",
            "subject": "subject",
            "body": "hello body",
            "attachments": [],
        }
        error_message = (
            "browser navigate failed: Error: INVALID_REQUEST: Error: Error: "
            "page.goto: net::ERR_ABORTED at https://mail.proton.me/u/0/inbox"
        )

        with (
            mock.patch.object(self.module, "load_openclaw_token", return_value="token"),
            mock.patch.object(self.module, "prepare_mail_target", side_effect=RuntimeError(error_message)),
        ):
            result = self.module.build_send_mail_preflight_package(draft, "ws://gateway", "profile")

        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["message"], error_message)
        self.assertEqual(result["adapter_failure"]["reason_code"], "send_mail_navigation_aborted")
        self.assertEqual(result["adapter_failure"]["failure_class"], "ui_adapter_failure")
        self.assertTrue(result["adapter_failure"]["repairable"])
        self.assertEqual(result["adapter_failure"]["restart_stage"], "SEND_MAIL")
        self.assertEqual(result["adapter_failure"]["next_action"], "restart:SEND_MAIL")

    def test_build_send_mail_preflight_package_marks_login_expired_as_manual_browser_blocker(self):
        draft = {
            "to": "security@example.com",
            "subject": "subject",
            "body": "hello body",
            "attachments": [],
        }

        with (
            mock.patch.object(self.module, "load_openclaw_token", return_value="token"),
            mock.patch.object(self.module, "prepare_mail_target", side_effect=RuntimeError("Proton 登录态失效，请先在浏览器登录")),
        ):
            result = self.module.build_send_mail_preflight_package(draft, "ws://gateway", "profile")

        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["message"], "Proton 登录态失效，请先在浏览器登录")
        self.assertEqual(result["adapter_failure"]["issue_key"], "send_mail_browser_auth_expired")
        self.assertEqual(result["adapter_failure"]["reason_code"], "send_mail_browser_auth_expired")
        self.assertEqual(result["adapter_failure"]["failure_class"], "external_session_auth")
        self.assertFalse(result["adapter_failure"]["repairable"])
        self.assertEqual(result["adapter_failure"]["restart_stage"], "SEND_MAIL")
        self.assertEqual(result["adapter_failure"]["next_action"], "manual_restart:SEND_MAIL")

    def test_verify_body_uses_compact_browser_result_contract(self):
        with mock.patch.object(
            self.module,
            "evaluate",
            return_value={"result": {"ok": True, "text_count": 2, "matching_preview": "hello security team"}},
        ) as evaluate:
            result = self.module.verify_body("token", "ws://gateway", "profile", "target", "Hello Security Team\n\nbody")

        self.assertTrue(result)
        fn = evaluate.call_args.args[4]
        self.assertIn("expectedPrefix", fn)
        self.assertIn("matching_preview", fn)
        self.assertNotIn("return {texts};", fn)


if __name__ == "__main__":
    unittest.main()
