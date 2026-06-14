import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_runtime_logging_module():
    spec = importlib.util.spec_from_file_location("runtime_logging_under_test", ROOT / "runtime_logging.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class SuggestionFaultInjectionTests(unittest.TestCase):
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

    def create_session_with_events(self, task: str, run_id: str, status: str, meta: dict, events: list[tuple[str, str, dict]]):
        session = self.module.create_session(task, run_id=run_id, meta=meta)
        for level, message, context in events:
            self.module.append_event(session, level, message, context=context)
        self.module.finalize_session(session, status, summary=f"{run_id} done", extra_meta=meta)
        return session

    def test_fault_injection_generates_distinct_suggestions_for_multiple_failure_classes(self):
        self.create_session_with_events(
            "task_watchdog",
            "watchdog-priority",
            "ok",
            {"repo": "_self_iterate_watchdog_probe"},
            [
                ("info", "watchdog repair candidate order", {"reason": "最新失败优先，同 repo 旧失败降权"}),
                ("warn", "watchdog deprioritized older failed run", {"selected_run_id": "run-new", "deprioritized_run_id": "run-old"}),
            ],
        )
        self.create_session_with_events(
            "task_watchdog",
            "watchdog-ledger",
            "ok",
            {"repo": "_self_iterate_watchdog_probe"},
            [
                ("warn", "watchdog repair ledger inconsistency detected", {"issues": ["pipeline_repairs 聚合账本落后于最新 repair 结果"]}),
            ],
        )
        self.create_session_with_events(
            "task_watchdog",
            "proton-heartbeat",
            "failed",
            {"repo": "_mail_check"},
            [
                ("warn", "watchdog 完成健康检查与修复扫描", {"proton_ok": False, "proton_reason": "缺少当天成功心跳；last exit code = 1"}),
            ],
        )
        self.create_session_with_events(
            "task_watchdog",
            "tick-stale",
            "failed",
            {"repo": "_vuln_tick"},
            [
                ("warn", "watchdog 完成健康检查与修复扫描", {"vuln_tick_ok": False, "vuln_tick_reason": "tick 成功心跳已过期 3600 秒；tick日志尾部: stuck"}),
            ],
        )
        self.create_session_with_events(
            "vuln_pipeline",
            "reprove-parse",
            "failed",
            {"repo": "owner/repo", "stage": "REPROVE"},
            [
                ("error", "REPROVE 失败：没有通过 PoC 实操验证的漏洞", {"stage": "REPROVE", "failure_reason": "缺少可执行 PoC 文件"}),
            ],
        )
        self.create_session_with_events(
            "vuln_pipeline",
            "self-iterate-plan",
            "failed",
            {"repo": "_self_iterate", "stage": "SELF_ITERATE_PLAN"},
            [
                ("error", "SELF_ITERATE_PLAN 异常：KeyError: 'self_iterate_analysis_typo'", {"stage": "SELF_ITERATE_PLAN"}),
            ],
        )

        board = self.module.build_suggestion_board(window_days=30)
        headlines = {item["headline"] for item in board["groups"]}

        self.assertIn("watchdog 先处理最新失败并下调同 repo 旧失败优先级", headlines)
        self.assertIn("修复成功后强制刷写 watchdog 聚合账本", headlines)
        self.assertIn("把邮件检查心跳与 launchctl 失败原因结构化输出", headlines)
        self.assertIn("把 tick 心跳过期与真实卡死分开判因", headlines)
        self.assertIn("把 PoC 输入与 REPROVE 结果做成结构化交接", headlines)
        self.assertIn("自我迭代阶段固定读取流水线代码与建议账本", headlines)
        self.assertGreaterEqual(board["group_count"], 6)

        board_path = self.module.write_suggestion_board(window_days=30)
        self.assertTrue(board_path.exists())
        saved = json.loads(board_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(saved["group_count"], 6)


if __name__ == "__main__":
    unittest.main()
