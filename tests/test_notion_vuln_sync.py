import importlib.util
import http.client
import json
import io
import sys
import tempfile
import urllib.error
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load_notion_sync_module():
    spec = importlib.util.spec_from_file_location("notion_sync_under_test", ROOT / "scripts" / "notion_vuln_sync.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def block_text(module, block):
    return module.block_plain_text(block)


class NotionVulnSyncTests(unittest.TestCase):
    def setUp(self):
        self.module = load_notion_sync_module()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.module.WORKSPACE = self.tmp
        self.module.STATE_DIR = self.tmp / "state" / "notion_vuln_sync"
        self.module.STATE_FILE = self.module.STATE_DIR / "index.json"
        self.module.LOCK_FILE = self.module.STATE_DIR / ".lock"
        self.module.VULN_PIPELINE_STATE_FILE = self.tmp / "state" / "vuln_pipeline" / "state.json"
        self.module.VULN_PIPELINE_CONFIG_FILE = self.tmp / "state" / "vuln_pipeline" / "config.json"
        self.module.MAIL_TODO_PATH = self.tmp / "memory" / "MAIL_TODO.md"

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_codex_env_uses_explicit_codex_api_key_when_using_pipeline_base_url(self):
        cfg = {
            "codex_base_url": "http://relay.internal/v1",
            "codex_api_key": "sk-configured-key",
        }
        self.module.VULN_PIPELINE_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.module.VULN_PIPELINE_CONFIG_FILE.write_text(json.dumps(cfg), encoding="utf-8")

        with mock.patch.dict(
            self.module.os.environ,
            {
                "OPENAI_API_KEY": "sk-stale-key",
                "OPENAI_BASE_URL": "http://wrong.example/v1",
            },
            clear=False,
        ):
            env = self.module.codex_env()

        self.assertEqual(env["OPENAI_BASE_URL"], "http://relay.internal/v1")
        self.assertEqual(env["BASE_URL"], "http://relay.internal/v1")
        self.assertEqual(env["OPENAI_API_KEY"], "sk-configured-key")

    def test_codex_env_drops_inherited_openai_api_key_when_using_pipeline_base_url_without_explicit_key(self):
        cfg = {"codex_base_url": "http://relay.internal/v1"}
        self.module.VULN_PIPELINE_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.module.VULN_PIPELINE_CONFIG_FILE.write_text(json.dumps(cfg), encoding="utf-8")

        with mock.patch.dict(
            self.module.os.environ,
            {
                "OPENAI_API_KEY": "sk-stale-key",
                "OPENAI_BASE_URL": "http://wrong.example/v1",
            },
            clear=False,
        ):
            env = self.module.codex_env()

        self.assertEqual(env["OPENAI_BASE_URL"], "http://relay.internal/v1")
        self.assertEqual(env["BASE_URL"], "http://relay.internal/v1")
        self.assertNotIn("OPENAI_API_KEY", env)

    def test_run_codex_match_prompt_pins_reasoning_effort_and_model(self):
        cfg = {
            "codex_base_url": "http://43.160.211.158/",
            "codex_api_key": "sk-test",
            "codex_model": "gpt-5.5",
            "codex_reasoning_effort": "xhigh",
            "mail_codex_timeout_seconds": 1200,
        }
        self.module.VULN_PIPELINE_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.module.VULN_PIPELINE_CONFIG_FILE.write_text(json.dumps(cfg), encoding="utf-8")

        completed = mock.Mock(returncode=0, stdout="", stderr="")
        output_path = self.module.STATE_DIR / "mail_cve_match_last_message.txt"

        def fake_run(cmd, **kwargs):
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text('{"matched": true}\n', encoding="utf-8")
            self.assertIn('-c', cmd)
            self.assertIn('model_reasoning_effort="xhigh"', cmd)
            self.assertEqual(cmd[-3:], ["-m", "gpt-5.5", "-"])
            return completed

        with mock.patch.object(self.module.subprocess, "run", side_effect=fake_run):
            result = self.module.run_codex_match_prompt("prompt")

        self.assertEqual(result, {"matched": True})

    def test_build_pipeline_record_keeps_vuln_content_and_omits_workflow_filler(self):
        repo_dir = self.tmp / "targets" / "apache__seatunnel"
        repo_dir.mkdir(parents=True, exist_ok=True)
        (repo_dir / "README.md").write_text("placeholder", encoding="utf-8")
        src_dir = repo_dir / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "server.py").write_text(
            "\n".join(
                [
                    "def before():",
                    "    return 'before'",
                    "",
                    "def dangerous_handler(user):",
                    "    if user is None:",
                    "        return secret_data()",
                    "    return 'ok'",
                    "",
                    "def after():",
                    "    return 'after'",
                ]
            ),
            encoding="utf-8",
        )

        report_dir = self.tmp / "reports" / "auto-run"
        vuln_dir = report_dir / "vulns"
        evidence_dir = report_dir / "evidence"
        vuln_dir.mkdir(parents=True, exist_ok=True)
        evidence_dir.mkdir(parents=True, exist_ok=True)

        (evidence_dir / "sample.headers").write_text("HTTP/1.1 200 OK\nContent-Type: text/plain", encoding="utf-8")
        (evidence_dir / "sample.body").write_text("secret proof body", encoding="utf-8")

        vuln_file = vuln_dir / "VULN-001.md"
        vuln_file.write_text(
            """# VULN-001: Example issue

- Severity: High
- Validation: `live`

## Impact

The endpoint leaks sensitive data to unauthenticated callers.

## 复现步骤

1. Request `/example`.

## 预期与实际

- Expected: deny access.
- Actual: returns sensitive data.

## 根因定位

- `src/server.py:4-6`
  - Missing auth guard.

## 证据引用

- `evidence/sample.headers`
- `evidence/sample.body`
""",
            encoding="utf-8",
        )

        record = self.module.build_pipeline_record(vuln_file, "apache/seatunnel", str(repo_dir))

        parent_texts = [block_text(self.module, block) for block in record["parent_blocks"]]
        repro_texts = [block_text(self.module, block) for block in record["child_pages"]["复现步骤与结果"]["blocks"]]
        audit_texts = [block_text(self.module, block) for block in record["child_pages"]["代码审计摘录"]["blocks"]]

        self.assertNotIn("关键证据摘要", parent_texts)
        self.assertNotIn("关键源码摘要", parent_texts)
        self.assertIn("响应头（sample.headers）", repro_texts)
        self.assertIn("响应体（sample.body）", repro_texts)
        self.assertNotIn("sample.headers", repro_texts)
        self.assertFalse(any("来源文件：" in text for text in repro_texts))
        self.assertFalse(any("本地文件路径" in text for text in parent_texts + repro_texts + audit_texts))
        self.assertTrue(any("The endpoint leaks sensitive data" in text for text in parent_texts))
        self.assertTrue(any("Expected: deny access." in text or "Actual: returns sensitive data." in text for text in repro_texts))
        self.assertIn("src/server.py:4-6", audit_texts)
        self.assertIn("Missing auth guard.", audit_texts)
        self.assertTrue(any("dangerous_handler" in text for text in audit_texts))
        self.assertNotIn("复验结论", parent_texts)
        self.assertNotIn("相关材料", parent_texts)
        self.assertNotIn("验证概况", repro_texts)
        self.assertNotIn("确认方式", repro_texts)
        banned_phrases = (
            "该漏洞已在自动化审计流程中识别并验证。",
            "已由审计智能体确认漏洞存在。当前流程不再强制要求程序级实操复验。",
            "该漏洞由审计智能体结合代码路径、运行现象与证据材料综合确认存在。",
            "已由审计智能体基于漏洞原理与证据材料确认该问题具有实际安全影响。",
        )
        for phrase in banned_phrases:
            self.assertNotIn(phrase, parent_texts)
            self.assertNotIn(phrase, repro_texts)

        self.assertEqual(record["status"], "完成")
        self.assertEqual(record["cve"], "未发送")

    def test_build_pipeline_record_includes_real_runtime_output_and_resolves_markdown_link_evidence(self):
        repo_dir = self.tmp / "targets" / "wei-shaw__sub2api"
        repo_dir.mkdir(parents=True, exist_ok=True)

        report_dir = self.tmp / "reports" / "auto-run"
        vuln_dir = report_dir / "vulns"
        evidence_dir = report_dir / "evidence"
        vuln_dir.mkdir(parents=True, exist_ok=True)
        evidence_dir.mkdir(parents=True, exist_ok=True)

        (evidence_dir / "vuln-001-run.txt").write_text(
            "change_password_status=200\nold_token_after_password_change_status=200\nRESULT: VULNERABLE\n",
            encoding="utf-8",
        )

        vuln_file = vuln_dir / "VULN-001.md"
        vuln_file.write_text(
            """# VULN-001 改密后旧 JWT 仍可继续访问受保护接口

## 复现步骤

1. 执行 PoC：

```bash
python3 poc_vuln_001_password_change_old_jwt.py > vuln-001-run.txt 2>&1
```

## 真实运行输出

关键输出如下：

```text
change_password_status=200
old_token_after_password_change_status=200
RESULT: VULNERABLE
```

上述输出已经直接证明旧 token 改密后仍然有效。

## 证据引用

- 运行输出：[vuln-001-run.txt](/tmp/reports/auto-run/evidence/vuln-001-run.txt)
""",
            encoding="utf-8",
        )
        # Replace the temporary placeholder link target with the real path after file creation.
        vuln_file.write_text(
            vuln_file.read_text(encoding="utf-8").replace(
                "/tmp/reports/auto-run/evidence/vuln-001-run.txt",
                str(evidence_dir / "vuln-001-run.txt"),
            ),
            encoding="utf-8",
        )

        record = self.module.build_pipeline_record(vuln_file, "Wei-Shaw/sub2api", str(repo_dir))

        repro_texts = [block_text(self.module, block) for block in record["child_pages"]["复现步骤与结果"]["blocks"]]

        self.assertTrue(any("真实运行输出" in text for text in repro_texts))
        self.assertTrue(any("运行结果（vuln-001-run.txt）" in text for text in repro_texts))
        self.assertTrue(any("old_token_after_password_change_status=200" in text for text in repro_texts))
        self.assertTrue(any("上述输出已经直接证明旧 token 改密后仍然有效。" in text for text in repro_texts))
        self.assertFalse(any("来源文件：" in text for text in repro_texts))
        self.assertFalse(any(str(evidence_dir) in text for text in repro_texts))
        self.assertFalse(any("本地文件路径" in text for text in repro_texts))

    def test_build_pipeline_record_infers_framework_from_artifact_path_when_repo_missing(self):
        repo_dir = self.tmp / "targets" / "strapi__strapi"
        target_file = repo_dir / "packages" / "plugins" / "users-permissions" / "server" / "controllers" / "auth.js"
        target_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text("module.exports = {}", encoding="utf-8")

        report_dir = self.tmp / "reports" / "auto-runs" / "20260314-121931-strapi-73ynoz"
        vuln_dir = report_dir / "vulns"
        vuln_dir.mkdir(parents=True, exist_ok=True)

        vuln_file = vuln_dir / "VULN-004.md"
        vuln_file.write_text(
            f"""# VULN-004 `confirmationToken` 没有过期时间，邮件确认链接可长期有效

## 风险等级

中危

## 根因定位

- [{target_file.name}]({target_file})
""",
            encoding="utf-8",
        )

        record = self.module.build_pipeline_record(vuln_file, "", "")

        self.assertEqual(record["repo"], "strapi/strapi")
        self.assertEqual(record["title"], "Strapi 框架 `confirmationToken` 没有过期时间，邮件确认链接可长期有效")

    def test_build_pipeline_record_inlines_full_code_for_referenced_code_files(self):
        repo_dir = self.tmp / "targets" / "wei-shaw__sub2api"
        repo_dir.mkdir(parents=True, exist_ok=True)
        src_dir = repo_dir / "backend" / "internal" / "service"
        src_dir.mkdir(parents=True, exist_ok=True)
        source_file = src_dir / "auth_service.go"
        source_file.write_text(
            "\n".join(
                [
                    "package service",
                    "",
                    "func beforeOne() string { return \"1\" }",
                    "func beforeTwo() string { return \"2\" }",
                    "func beforeThree() string { return \"3\" }",
                    "func RevokeAllUserSessions() error {",
                    "    return deleteRefreshTokensOnly()",
                    "}",
                    "func afterOne() string { return \"4\" }",
                    "func afterTwo() string { return \"5\" }",
                    "func afterThree() string { return \"6\" }",
                ]
            ),
            encoding="utf-8",
        )

        report_dir = self.tmp / "reports" / "auto-run"
        vuln_dir = report_dir / "vulns"
        evidence_dir = report_dir / "evidence"
        vuln_dir.mkdir(parents=True, exist_ok=True)
        evidence_dir.mkdir(parents=True, exist_ok=True)

        (evidence_dir / "poc_vuln_002.py").write_text(
            "\n".join(
                [
                    "import requests",
                    "",
                    "def main():",
                    "    token = login()",
                    "    revoke_all_sessions(token)",
                    "    assert old_token_still_works(token)",
                    "",
                    "if __name__ == '__main__':",
                    "    main()",
                ]
            ),
            encoding="utf-8",
        )

        vuln_file = vuln_dir / "VULN-002.md"
        vuln_file.write_text(
            f"""# VULN-002 revoke all sessions

## 根因定位

- `backend/internal/service/auth_service.go:6-7`
  - only refresh tokens are deleted.

## 证据引用

- PoC 脚本：[`poc_vuln_002.py`]({evidence_dir / "poc_vuln_002.py"})
""",
            encoding="utf-8",
        )

        record = self.module.build_pipeline_record(vuln_file, "Wei-Shaw/sub2api", str(repo_dir))

        repro_texts = [block_text(self.module, block) for block in record["child_pages"]["复现步骤与结果"]["blocks"]]
        audit_texts = [block_text(self.module, block) for block in record["child_pages"]["代码审计摘录"]["blocks"]]

        self.assertTrue(any("assert old_token_still_works(token)" in text for text in repro_texts))
        self.assertTrue(any("PoC 与运行结果摘录" in text for text in repro_texts))
        self.assertTrue(any("PoC 代码（poc_vuln_002.py）" in text for text in repro_texts))
        self.assertTrue(any("func beforeOne() string { return \"1\" }" in text for text in audit_texts))
        self.assertTrue(any("func afterThree() string { return \"6\" }" in text for text in audit_texts))
        self.assertFalse(any(">    6 |" in text for text in audit_texts))
        self.assertFalse(any("本地文件路径" in text for text in repro_texts + audit_texts))

    def test_build_pipeline_record_omits_empty_pages_instead_of_using_generic_fallback(self):
        repo_dir = self.tmp / "targets" / "apache__seatunnel"
        repo_dir.mkdir(parents=True, exist_ok=True)
        src_dir = repo_dir / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "server.py").write_text(
            "\n".join(
                [
                    "def dangerous_handler(user):",
                    "    if user is None:",
                    "        return secret_data()",
                    "    return 'ok'",
                ]
            ),
            encoding="utf-8",
        )

        report_dir = self.tmp / "reports" / "minimal-run"
        vuln_dir = report_dir / "vulns"
        vuln_dir.mkdir(parents=True, exist_ok=True)

        vuln_file = vuln_dir / "VULN-009.md"
        vuln_file.write_text(
            """# VULN-009: Minimal issue

- 风险等级：高危

## 根因定位

- `src/server.py:1-3`
  - Missing auth guard.
""",
            encoding="utf-8",
        )

        record = self.module.build_pipeline_record(vuln_file, "apache/seatunnel", str(repo_dir))

        parent_texts = [block_text(self.module, block) for block in record["parent_blocks"]]
        self.assertNotIn("复现步骤与结果", record["child_pages"])
        self.assertNotIn("影响分析与修复建议", record["child_pages"])
        self.assertIn("代码审计摘录", record["child_pages"])
        self.assertFalse(any("自动化审计流程" in text for text in parent_texts))
        self.assertFalse(any("审计智能体" in text for text in parent_texts))

    def test_build_pipeline_record_uses_real_route_instead_of_localhost_host_for_keying(self):
        repo_dir = self.tmp / "targets" / "opf__openproject"
        repo_dir.mkdir(parents=True, exist_ok=True)
        vuln_dir = self.tmp / "reports" / "auto-run" / "vulns"
        vuln_dir.mkdir(parents=True, exist_ok=True)

        redirect_file = vuln_dir / "VULN-001.md"
        redirect_file.write_text(
            """# VULN-001 未鉴权开放重定向 `/external_redirect`

## 复现步骤

```bash
curl -i "http://127.0.0.1:3900/external_redirect?url=https%3A%2F%2Fexample.com%2Faudit-openproject-open-redirect"
```
""",
            encoding="utf-8",
        )

        health_file = vuln_dir / "VULN-002.md"
        health_file.write_text(
            """# VULN-002 未鉴权完整健康检查泄露内部运行信息

## 复现步骤

```bash
curl -i http://127.0.0.1:3900/health_check
curl -i http://127.0.0.1:3900/health_checks/all
```
""",
            encoding="utf-8",
        )

        redirect_record = self.module.build_pipeline_record(redirect_file, "opf/openproject", str(repo_dir))
        health_record = self.module.build_pipeline_record(health_file, "opf/openproject", str(repo_dir))

        self.assertIn("external_redirect", redirect_record["key"])
        self.assertIn("health_check", health_record["key"])
        self.assertNotEqual(redirect_record["key"], health_record["key"])

    def test_build_email_record_keeps_only_message_content_and_source_metadata(self):
        record = self.module.build_email_record(
            "Apache Seatunnel vulnerability report",
            "researcher@example.com",
            "Unauthenticated requests can read administrative data from the management endpoint.",
        )

        parent_texts = [block_text(self.module, block) for block in record["parent_blocks"]]
        child_names = list(record["child_pages"].keys())
        child_texts = [
            block_text(self.module, block)
            for block in record["child_pages"]["邮件原文摘录"]["blocks"]
        ]

        banned_phrases = (
            "该邮件被判定为漏洞相关邮件，等待进一步研判。",
            "自动研判",
            "后续动作",
            "当前邮件同步只保留正文摘录与自动研判结果；如需更细粒度结构化内容，请补充原始附件或更多上下文。",
        )
        for phrase in banned_phrases:
            self.assertNotIn(phrase, parent_texts)
            self.assertNotIn(phrase, child_texts)

        self.assertEqual(child_names, ["邮件原文摘录"])
        self.assertIn("漏洞原理", parent_texts)
        self.assertIn("相关信息", parent_texts)
        self.assertIn("发件人：researcher@example.com", parent_texts)
        self.assertIn("主题：Apache Seatunnel vulnerability report", parent_texts)
        self.assertIn(
            "Unauthenticated requests can read administrative data from the management endpoint.",
            parent_texts,
        )

    def test_code_block_normalizes_unsupported_language_to_plain_text(self):
        block = self.module.code_block("GET /api/health", "http")
        self.assertEqual(block["code"]["language"], "plain text")

    def test_markdown_to_blocks_normalizes_fenced_http_language(self):
        blocks = self.module.markdown_to_blocks(
            "## Repro\n\n```http\nGET /api/health HTTP/1.1\nHost: example.test\n```"
        )
        code_blocks = [block for block in blocks if block["type"] == "code"]
        self.assertEqual(len(code_blocks), 1)
        self.assertEqual(code_blocks[0]["code"]["language"], "plain text")

    def test_normalize_notion_code_language_maps_tsx_to_typescript(self):
        self.assertEqual(self.module.normalize_notion_code_language("tsx"), "typescript")

    def test_notion_client_request_retries_transient_urlerror(self):
        client = self.module.NotionClient("test-key", "data-source")

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read(self):
                return b'{"ok": true}'

        with mock.patch.object(
            self.module.urllib.request,
            "urlopen",
            side_effect=[
                urllib.error.URLError("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol"),
                FakeResponse(),
            ],
        ) as urlopen_mock:
            with mock.patch.object(self.module.time, "sleep") as sleep_mock:
                data = client.request("GET", "/pages/test")

        self.assertEqual(data, {"ok": True})
        self.assertEqual(urlopen_mock.call_count, 2)
        self.assertGreaterEqual(sleep_mock.call_count, 2)

    def test_notion_client_request_retries_incomplete_read(self):
        client = self.module.NotionClient("test-key", "data-source")

        class BrokenResponse:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read(self):
                raise http.client.IncompleteRead(b"", 0)

        class OkResponse:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read(self):
                return b'{"ok": true}'

        with mock.patch.object(
            self.module.urllib.request,
            "urlopen",
            side_effect=[BrokenResponse(), OkResponse()],
        ) as urlopen_mock:
            with mock.patch.object(self.module.time, "sleep") as sleep_mock:
                data = client.request("GET", "/pages/test")

        self.assertEqual(data, {"ok": True})
        self.assertEqual(urlopen_mock.call_count, 2)
        self.assertGreaterEqual(sleep_mock.call_count, 2)

    def test_update_record_submission_status_updates_state_and_page(self):
        self.module.STATE_DIR = self.tmp / "state" / "notion_vuln_sync"
        self.module.STATE_FILE = self.module.STATE_DIR / "index.json"
        self.module.LOCK_FILE = self.module.STATE_DIR / ".lock"
        artifact = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-001.md"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("# VULN-001", encoding="utf-8")
        self.module.save_state(
            {
                "version": 1,
                "records": {
                    "seatunnel-test": {
                        "page_id": "page-1",
                        "title": "Seatunnel test",
                        "artifact": str(artifact),
                        "data_source_id": "ds-1",
                        "status": "完成",
                        "cve": "未发送",
                        "cnnd": "待提交",
                    }
                },
            }
        )

        class FakeClient:
            def __init__(self, api_key, data_source_id):
                self.api_key = api_key
                self.data_source_id = data_source_id
                self.updated = None

            def update_page(self, page_id, properties=None, icon=None):
                self.updated = (page_id, properties)

            def get_page(self, page_id):
                return {
                    "properties": {
                        "状态": {"select": {"name": "完成"}},
                        "CVE": {"rich_text": [{"plain_text": "漏洞已提交"}]},
                        "CNND": {"rich_text": [{"plain_text": "待提交"}]},
                    }
                }

        with mock.patch.object(self.module, "load_notion_api_key", return_value="secret"):
            with mock.patch.object(self.module, "NotionClient", FakeClient):
                result = self.module.update_record_submission_status(str(artifact), cve="漏洞已提交")

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "完成")
        self.assertEqual(result["cve"], "漏洞已提交")
        saved = self.module.load_state()
        self.assertEqual(saved["records"]["seatunnel-test"]["status"], "完成")
        self.assertEqual(saved["records"]["seatunnel-test"]["cve"], "漏洞已提交")

    def test_update_record_submission_status_falls_back_to_canonical_key_when_artifact_changed(self):
        repo_dir = self.tmp / "targets" / "opf__openproject"
        repo_dir.mkdir(parents=True, exist_ok=True)
        old_artifact = self.tmp / "reports" / "old-run" / "vulns" / "VULN-001.md"
        new_artifact = self.tmp / "reports" / "new-run" / "vulns" / "VULN-001.md"
        old_artifact.parent.mkdir(parents=True, exist_ok=True)
        new_artifact.parent.mkdir(parents=True, exist_ok=True)
        vuln_text = """# VULN-001 未鉴权开放重定向 `/external_redirect`

## 复现步骤

```bash
curl -i "http://127.0.0.1:3900/external_redirect?url=https%3A%2F%2Fexample.com%2Faudit-openproject-open-redirect"
```
"""
        old_artifact.write_text(vuln_text, encoding="utf-8")
        new_artifact.write_text(vuln_text, encoding="utf-8")
        record = self.module.build_pipeline_record(new_artifact, "opf/openproject", str(repo_dir))
        self.module.VULN_PIPELINE_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.module.VULN_PIPELINE_STATE_FILE.write_text(
            json.dumps(
                {
                    "runs": [
                        {
                            "run_id": "run-1",
                            "repo": "opf/openproject",
                            "artifacts": {
                                "report_dir": str(new_artifact.parent.parent),
                                "repo_dir": str(repo_dir),
                            },
                        }
                    ]
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.module.save_state(
            {
                "version": 1,
                "records": {
                    record["key"]: {
                        "page_id": "page-1",
                        "title": record["title"],
                        "artifact": str(old_artifact),
                        "data_source_id": "ds-1",
                        "status": "完成",
                        "cve": "未发送",
                        "cnnd": "待提交",
                    }
                },
            }
        )

        class FakeClient:
            def __init__(self, api_key, data_source_id):
                self.api_key = api_key
                self.data_source_id = data_source_id

            def update_page(self, page_id, properties=None, icon=None):
                return None

            def get_page(self, page_id):
                return {
                    "properties": {
                        "状态": {"select": {"name": "完成"}},
                        "CVE": {"rich_text": [{"plain_text": "漏洞已提交"}]},
                        "CNND": {"rich_text": [{"plain_text": "待提交"}]},
                    }
                }

        with mock.patch.object(self.module, "load_notion_api_key", return_value="secret"):
            with mock.patch.object(self.module, "NotionClient", FakeClient):
                result = self.module.update_record_submission_status(str(new_artifact), cve="漏洞已提交")

        self.assertTrue(result["ok"])
        saved = self.module.load_state()["records"][record["key"]]
        self.assertEqual(saved["artifact"], str(new_artifact.resolve()))
        self.assertEqual(saved["artifact_aliases"], [str(old_artifact)])
        self.assertEqual(saved["cve"], "漏洞已提交")

    def test_update_record_submission_status_falls_back_to_disambiguated_canonical_key(self):
        repo_dir = self.tmp / "targets" / "opf__openproject"
        repo_dir.mkdir(parents=True, exist_ok=True)
        old_artifact = self.tmp / "reports" / "old-run" / "vulns" / "VULN-001.md"
        new_artifact = self.tmp / "reports" / "new-run" / "vulns" / "VULN-001.md"
        other_artifact = self.tmp / "reports" / "another-run" / "vulns" / "VULN-009.md"
        old_artifact.parent.mkdir(parents=True, exist_ok=True)
        new_artifact.parent.mkdir(parents=True, exist_ok=True)
        other_artifact.parent.mkdir(parents=True, exist_ok=True)
        vuln_text = """# VULN-001 未鉴权开放重定向 `/external_redirect`

## 复现步骤

```bash
curl -i "http://127.0.0.1:3900/external_redirect?url=https%3A%2F%2Fexample.com%2Faudit-openproject-open-redirect"
```
"""
        old_artifact.write_text(vuln_text, encoding="utf-8")
        new_artifact.write_text(vuln_text, encoding="utf-8")
        other_artifact.write_text("# unrelated", encoding="utf-8")
        record = self.module.build_pipeline_record(new_artifact, "opf/openproject", str(repo_dir))
        suffixed_key = f"{record['key']}-rerun"
        self.module.VULN_PIPELINE_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.module.VULN_PIPELINE_STATE_FILE.write_text(
            json.dumps(
                {
                    "runs": [
                        {
                            "run_id": "run-1",
                            "repo": "opf/openproject",
                            "artifacts": {
                                "report_dir": str(new_artifact.parent.parent),
                                "repo_dir": str(repo_dir),
                            },
                        }
                    ]
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.module.save_state(
            {
                "version": 1,
                "records": {
                    record["key"]: {
                        "page_id": "page-other",
                        "title": "OpenProject 框架 另一条碰撞 key 的漏洞",
                        "artifact": str(other_artifact),
                        "data_source_id": "ds-1",
                        "status": "完成",
                        "cve": "未发送",
                        "cnnd": "待提交",
                    },
                    suffixed_key: {
                        "page_id": "page-1",
                        "title": record["title"],
                        "fingerprint": record["fingerprint"],
                        "artifact": str(old_artifact),
                        "data_source_id": "ds-1",
                        "status": "完成",
                        "cve": "未发送",
                        "cnnd": "待提交",
                    },
                },
            }
        )

        class FakeClient:
            def __init__(self, api_key, data_source_id):
                self.api_key = api_key
                self.data_source_id = data_source_id

            def update_page(self, page_id, properties=None, icon=None):
                return None

            def get_page(self, page_id):
                return {
                    "properties": {
                        "状态": {"select": {"name": "完成"}},
                        "CVE": {"rich_text": [{"plain_text": "漏洞已提交"}]},
                        "CNND": {"rich_text": [{"plain_text": "待提交"}]},
                    }
                }

        with mock.patch.object(self.module, "load_notion_api_key", return_value="secret"):
            with mock.patch.object(self.module, "NotionClient", FakeClient):
                result = self.module.update_record_submission_status(str(new_artifact), cve="漏洞已提交")

        self.assertTrue(result["ok"])
        saved = self.module.load_state()["records"][suffixed_key]
        self.assertEqual(saved["artifact"], str(new_artifact.resolve()))
        self.assertEqual(saved["artifact_aliases"], [str(old_artifact)])
        self.assertEqual(saved["cve"], "漏洞已提交")

    def test_sync_record_reuses_existing_artifact_even_when_key_changes(self):
        artifact = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-004.md"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("# VULN-004", encoding="utf-8")
        self.module.save_state(
            {
                "version": 1,
                "records": {
                    "old-key": {
                        "page_id": "page-1",
                        "title": "目标框架 框架 `confirmationToken` 没有过期时间，邮件确认链接可长期有效",
                        "source": "pipeline",
                        "fingerprint": "old-fingerprint",
                        "status": "完成",
                        "cve": "未发送",
                        "cnnd": "待提交",
                        "sync_version": self.module.SYNC_VERSION,
                        "verified": True,
                        "verification": {"ok": True, "issues": []},
                        "artifact": str(artifact),
                        "quality_score": 1,
                        "created_at": "2026-03-17T10:00:00+00:00",
                    }
                },
            }
        )

        calls = {"create": 0, "update": 0}

        class FakeClient:
            def __init__(self, api_key, data_source_id):
                self.api_key = api_key
                self.data_source_id = data_source_id

            def get_page(self, page_id):
                return {"id": page_id, "properties": {"标题": {"title": [{"plain_text": "placeholder"}]}}}

            def find_page_by_title(self, title):
                return None

            def create_database_page(self, properties, icon=None):
                calls["create"] += 1
                return {"id": "page-created"}

            def update_page(self, page_id, properties=None, icon=None):
                calls["update"] += 1

        record = {
            "key": "new-key",
            "title": "Strapi 框架 `confirmationToken` 没有过期时间，邮件确认链接可长期有效",
            "source": "pipeline",
            "fingerprint": "new-fingerprint",
            "status": "完成",
            "category": "框架",
            "severity": "中危",
            "cve": "漏洞已提交",
            "cnnd": "待提交",
            "tags": [],
            "parent_blocks": [{"type": "paragraph", "paragraph": {"rich_text": [{"plain_text": "body"}]}}],
            "child_pages": {"复现步骤与结果": {"icon": {"type": "emoji", "emoji": "🧪"}, "blocks": [{"type": "paragraph", "paragraph": {"rich_text": [{"plain_text": "repro"}]}}]}},
            "icon": {"type": "emoji", "emoji": "⚠️"},
            "artifact": str(artifact),
            "repo_dir": "",
        }

        with mock.patch.object(self.module, "load_notion_api_key", return_value="secret"), mock.patch.object(
            self.module, "NotionClient", FakeClient
        ), mock.patch.object(self.module, "validate_record_structure"), mock.patch.object(
            self.module, "verify_sync", return_value={"ok": True, "issues": []}
        ), mock.patch.object(
            self.module, "full_reset_page", return_value={}
        ) as full_reset_mock, mock.patch.object(
            self.module, "preserve_parent_upsert_children", return_value={}
        ) as preserve_mock:
            result = self.module.sync_record(record, database_url="https://example.com", data_source_id="ds-1")

        self.assertTrue(result["ok"])
        self.assertFalse(result["created"])
        self.assertEqual(result["page_id"], "page-1")
        self.assertEqual(calls["create"], 0)
        self.assertEqual(calls["update"], 1)
        full_reset_mock.assert_called_once()
        preserve_mock.assert_not_called()
        saved = self.module.load_state()["records"]
        self.assertNotIn("old-key", saved)
        self.assertIn("new-key", saved)
        self.assertEqual(saved["new-key"]["page_id"], "page-1")
        self.assertEqual(saved["new-key"]["artifact"], str(artifact))

    def test_sync_record_lower_quality_duplicate_keeps_artifact_alias_for_followup_updates(self):
        primary = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-001.md"
        duplicate = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-002.md"
        primary.parent.mkdir(parents=True, exist_ok=True)
        primary.write_text("# VULN-001", encoding="utf-8")
        duplicate.write_text("# VULN-002", encoding="utf-8")
        self.module.save_state(
            {
                "version": 1,
                "records": {
                    "same-key": {
                        "page_id": "page-1",
                        "title": "Primary finding",
                        "source": "pipeline",
                        "fingerprint": "old-fingerprint",
                        "status": "完成",
                        "cve": "未发送",
                        "cnnd": "待提交",
                        "sync_version": self.module.SYNC_VERSION,
                        "verified": True,
                        "verification": {"ok": True, "issues": []},
                        "artifact": str(primary),
                        "quality_score": 90,
                        "created_at": "2026-03-20T13:00:00+00:00",
                    }
                },
            }
        )

        record = {
            "key": "same-key",
            "title": "Primary finding",
            "source": "pipeline",
            "fingerprint": "new-fingerprint",
            "status": "完成",
            "category": "框架",
            "severity": "低危",
            "cve": "未发送",
            "cnnd": "待提交",
            "tags": [],
            "parent_blocks": [{"type": "paragraph", "paragraph": {"rich_text": [{"plain_text": "body"}]}}],
            "child_pages": {},
            "icon": {"type": "emoji", "emoji": "⚠️"},
            "artifact": str(duplicate),
            "repo_dir": "",
        }

        with mock.patch.object(self.module, "load_notion_api_key", return_value="secret"), mock.patch.object(
            self.module, "validate_record_structure"
        ):
            result = self.module.sync_record(record, database_url="https://example.com", data_source_id="ds-1")

        self.assertTrue(result["ok"])
        self.assertTrue(result["skipped"])
        self.assertEqual(result["reason"], "lower-quality-duplicate")
        saved = self.module.load_state()["records"]["same-key"]
        self.assertEqual(saved["artifact"], str(primary))
        self.assertEqual(saved["artifact_aliases"], [str(duplicate.resolve())])

    def test_sync_record_disambiguates_distinct_findings_that_share_a_canonical_key(self):
        primary = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-001.md"
        duplicate = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-002.md"
        primary.parent.mkdir(parents=True, exist_ok=True)
        primary.write_text("# VULN-001", encoding="utf-8")
        duplicate.write_text("# VULN-002", encoding="utf-8")
        self.module.save_state(
            {
                "version": 1,
                "records": {
                    "same-key": {
                        "page_id": "page-1",
                        "title": "Primary finding",
                        "source": "pipeline",
                        "fingerprint": "old-fingerprint",
                        "status": "完成",
                        "cve": "未发送",
                        "cnnd": "待提交",
                        "sync_version": self.module.SYNC_VERSION,
                        "verified": True,
                        "verification": {"ok": True, "issues": []},
                        "artifact": str(primary),
                        "quality_score": 90,
                        "created_at": "2026-03-20T13:00:00+00:00",
                    }
                },
            }
        )

        calls = {"create": 0, "update": 0}

        class FakeClient:
            def __init__(self, api_key, data_source_id):
                self.api_key = api_key
                self.data_source_id = data_source_id

            def get_page(self, page_id):
                return {"id": page_id, "properties": {"标题": {"title": [{"plain_text": "placeholder"}]}}}

            def find_page_by_title(self, title):
                return None

            def create_database_page(self, properties, icon=None):
                calls["create"] += 1
                return {"id": "page-created"}

            def update_page(self, page_id, properties=None, icon=None):
                calls["update"] += 1

        record = {
            "key": "same-key",
            "title": "Different finding",
            "source": "pipeline",
            "fingerprint": "new-fingerprint",
            "status": "完成",
            "category": "框架",
            "severity": "低危",
            "cve": "未发送",
            "cnnd": "待提交",
            "tags": [],
            "parent_blocks": [{"type": "paragraph", "paragraph": {"rich_text": [{"plain_text": "body"}]}}],
            "child_pages": {},
            "icon": {"type": "emoji", "emoji": "⚠️"},
            "artifact": str(duplicate),
            "repo_dir": "",
        }

        with mock.patch.object(self.module, "load_notion_api_key", return_value="secret"), mock.patch.object(
            self.module, "NotionClient", FakeClient
        ), mock.patch.object(self.module, "validate_record_structure"), mock.patch.object(
            self.module, "verify_sync", return_value={"ok": True, "issues": []}
        ), mock.patch.object(
            self.module, "full_reset_page", return_value={}
        ) as full_reset_mock, mock.patch.object(
            self.module, "preserve_parent_upsert_children", return_value={}
        ) as preserve_mock:
            result = self.module.sync_record(record, database_url="https://example.com", data_source_id="ds-1")

        self.assertTrue(result["ok"])
        self.assertTrue(result["created"])
        self.assertNotEqual(result["key"], "same-key")
        self.assertTrue(result["key"].startswith("same-key-"))
        self.assertEqual(calls["create"], 1)
        self.assertEqual(calls["update"], 1)
        full_reset_mock.assert_called_once()
        preserve_mock.assert_not_called()
        saved = self.module.load_state()["records"]
        self.assertIn("same-key", saved)
        self.assertIn(result["key"], saved)
        self.assertEqual(saved[result["key"]]["artifact"], str(duplicate))

    def test_promote_pipeline_cve_from_email_uses_agent_selected_artifact(self):
        self.module.STATE_DIR = self.tmp / "state" / "notion_vuln_sync"
        self.module.STATE_FILE = self.module.STATE_DIR / "index.json"
        self.module.LOCK_FILE = self.module.STATE_DIR / ".lock"
        self.module.VULN_PIPELINE_STATE_FILE = self.tmp / "state" / "vuln_pipeline" / "state.json"
        self.module.VULN_PIPELINE_CONFIG_FILE = self.tmp / "state" / "vuln_pipeline" / "config.json"

        artifact = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-004.md"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("# VULN-004", encoding="utf-8")
        queue_path = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-1" / "mail_queue.json"
        queue_path.parent.mkdir(parents=True, exist_ok=True)
        queue_path.write_text(
            json.dumps(
                [
                    {
                        "status": "sent",
                        "vuln_id": "VULN-004",
                        "subject": "[SECURITY][grafana/grafana] Organization-Level Editor Can Trigger Blind SSRF via Alert Receiver Test API",
                        "title": "组织级 `Editor` 可通过告警接收器测试接口触发盲 SSRF",
                        "title_en": "Organization-Level Editor Can Trigger Blind SSRF via Alert Receiver Test API",
                        "title_zh": "组织级 Editor 可通过告警接收器测试接口触发盲 SSRF",
                    }
                ],
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.module.VULN_PIPELINE_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.module.VULN_PIPELINE_STATE_FILE.write_text(
            json.dumps(
                {
                    "runs": [
                        {
                            "run_id": "run-1",
                            "repo": "grafana/grafana",
                            "artifacts": {
                                "report_dir": str(artifact.parent.parent),
                                "mail_queue": str(queue_path),
                            },
                        }
                    ]
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.module.save_state(
            {
                "version": 1,
                "records": {
                    "grafana-test": {
                        "page_id": "page-1",
                        "title": "Grafana test",
                        "artifact": str(artifact),
                        "data_source_id": "ds-1",
                        "status": "完成",
                        "cve": "漏洞已提交",
                        "cnnd": "待提交",
                    }
                },
            }
        )

        updates = []

        def fake_update(target_artifact, *, status=None, cve=None, cnnd=None):
            updates.append((target_artifact, status, cve, cnnd))
            saved = self.module.load_state()
            saved["records"]["grafana-test"]["cve"] = cve
            self.module.save_state(saved)
            return {"ok": True, "status": "完成", "cve": cve, "cnnd": "待提交"}

        with mock.patch.object(
            self.module,
            "choose_pipeline_record_with_agent",
            return_value={
                "decision": "match",
                "artifact": str(artifact),
                "reason": "mail subject explicitly references the original disclosure thread",
                "confidence": 0.97,
                "candidate": {
                    "run_id": "run-1",
                    "repo": "grafana/grafana",
                    "vuln_id": "VULN-004",
                    "subject": "[SECURITY][grafana/grafana] Organization-Level Editor Can Trigger Blind SSRF via Alert Receiver Test API",
                },
            },
        ):
            with mock.patch.object(self.module, "update_record_submission_status", side_effect=fake_update):
                result = self.module.promote_pipeline_cve_from_email(
                    "Re: [SECURITY][grafana/grafana] Organization-Level Editor Can Trigger Blind SSRF via Alert Receiver Test API",
                    "security@grafana.com",
                    "We have reserved CVE-2026-42424 for this issue.",
                )

        self.assertTrue(result["updated"])
        self.assertEqual(result["cve"], "CVE-2026-42424")
        self.assertEqual(result["repo"], "grafana/grafana")
        self.assertEqual(result["reason"], "mail subject explicitly references the original disclosure thread")
        self.assertEqual(updates, [(str(artifact), None, "CVE-2026-42424", None)])

    def test_choose_pipeline_record_with_agent_returns_none_when_agent_declines(self):
        self.module.STATE_DIR = self.tmp / "state" / "notion_vuln_sync"
        self.module.STATE_FILE = self.module.STATE_DIR / "index.json"
        self.module.LOCK_FILE = self.module.STATE_DIR / ".lock"
        self.module.VULN_PIPELINE_STATE_FILE = self.tmp / "state" / "vuln_pipeline" / "state.json"

        artifact = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-001.md"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("# VULN-001", encoding="utf-8")
        queue_path = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-1" / "mail_queue.json"
        queue_path.parent.mkdir(parents=True, exist_ok=True)
        queue_path.write_text(
            json.dumps(
                [{"status": "sent", "vuln_id": "VULN-001", "subject": "subject", "title": "title", "title_en": "title", "title_zh": "标题"}],
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.module.VULN_PIPELINE_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.module.VULN_PIPELINE_STATE_FILE.write_text(
            json.dumps(
                {"runs": [{"run_id": "run-1", "repo": "grafana/grafana", "artifacts": {"report_dir": str(artifact.parent.parent), "mail_queue": str(queue_path)}}]},
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.module.save_state(
            {"version": 1, "records": {"grafana-test": {"page_id": "page-1", "artifact": str(artifact), "cve": "漏洞已提交"}}}
        )

        with mock.patch.object(
            self.module,
            "run_codex_match_prompt",
            return_value={"decision": "none", "artifact": "", "confidence": 0.2, "reason": "insufficient evidence"},
        ):
            result = self.module.choose_pipeline_record_with_agent("subject", "sender", "body CVE-2026-42424", "CVE-2026-42424")

        self.assertEqual(result["decision"], "none")
        self.assertEqual(result["reason"], "insufficient evidence")

    def test_choose_pipeline_record_with_agent_falls_back_to_local_match_when_codex_fails(self):
        self.module.STATE_DIR = self.tmp / "state" / "notion_vuln_sync"
        self.module.STATE_FILE = self.module.STATE_DIR / "index.json"
        self.module.LOCK_FILE = self.module.STATE_DIR / ".lock"
        self.module.VULN_PIPELINE_STATE_FILE = self.tmp / "state" / "vuln_pipeline" / "state.json"

        artifact = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-004.md"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("# VULN-004", encoding="utf-8")
        queue_path = self.tmp / "state" / "vuln_pipeline" / "runs" / "run-1" / "mail_queue.json"
        queue_path.parent.mkdir(parents=True, exist_ok=True)
        queue_path.write_text(
            json.dumps(
                [
                    {
                        "status": "sent",
                        "vuln_id": "VULN-004",
                        "subject": "[SECURITY][grafana/grafana] Organization-Level Editor Can Trigger Blind SSRF via Alert Receiver Test API",
                        "title": "组织级 Editor 可通过告警接收器测试接口触发盲 SSRF",
                        "title_en": "Organization-Level Editor Can Trigger Blind SSRF via Alert Receiver Test API",
                        "title_zh": "组织级 Editor 可通过告警接收器测试接口触发盲 SSRF",
                    }
                ],
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.module.VULN_PIPELINE_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.module.VULN_PIPELINE_STATE_FILE.write_text(
            json.dumps(
                {
                    "runs": [
                        {
                            "run_id": "run-1",
                            "repo": "grafana/grafana",
                            "artifacts": {"report_dir": str(artifact.parent.parent), "mail_queue": str(queue_path)},
                        }
                    ]
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.module.save_state(
            {"version": 1, "records": {"grafana-test": {"page_id": "page-1", "artifact": str(artifact), "cve": "漏洞已提交"}}}
        )

        with mock.patch.object(self.module, "run_codex_match_prompt", side_effect=self.module.SyncError("智能体判断失败: 502")):
            result = self.module.choose_pipeline_record_with_agent(
                "Re: [SECURITY][grafana/grafana] Organization-Level Editor Can Trigger Blind SSRF via Alert Receiver Test API",
                "security@grafana.com",
                "We have reserved CVE-2026-42424 for this issue.",
                "CVE-2026-42424",
            )

        self.assertEqual(result["decision"], "match")
        self.assertEqual(result["artifact"], str(artifact))
        self.assertIn("local-match", result["reason"])

    def test_main_email_only_promotes_when_assessment_accepts_with_cve(self):
        body_path = self.tmp / "mail.txt"
        body_path.write_text("assigned CVE mail body", encoding="utf-8")

        with mock.patch.object(
            self.module,
            "summarize_email_natural_language",
            return_value="对方来信确认问题并给出 CVE 编号",
        ), mock.patch.object(
            self.module,
            "update_mail_todo_memory",
            return_value={
                "updated": True,
                "path": str(self.tmp / "memory" / "MAIL_TODO.md"),
                "summary_zh": "已把对方要求补充材料写入长期待办。",
                "reason": "needs follow-up",
            },
        ), mock.patch.object(
            self.module,
            "assess_email_acceptance",
            return_value={
                "action": "accepted_with_cve",
                "accepted_with_cve": True,
                "cve": "CVE-2026-55555",
                "summary_zh": "对方已受理并分配 CVE",
                "reason": "mail explicitly assigns a CVE",
            },
        ), mock.patch.object(
            self.module,
            "is_vulnerability_related",
            return_value=True,
        ), mock.patch.object(
            self.module,
            "apply_pipeline_email_followup",
            return_value={"updated": True, "action": "accepted_with_cve", "cve": "CVE-2026-55555", "artifact": "/tmp/VULN.md", "run_id": "run-1", "vuln_id": "VULN-001", "repo": "grafana/grafana"},
        ) as followup_mock, mock.patch.object(sys, "argv", [
            "notion_vuln_sync.py",
            "--source",
            "email",
            "--subject",
            "subject",
            "--sender",
            "sender",
            "--body-file",
            str(body_path),
        ]):
            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = self.module.main()

        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["source"], "email")
        self.assertEqual(payload["mail_summary"], "对方来信确认问题并给出 CVE 编号")
        self.assertTrue(payload["mail_todo_update"]["updated"])
        self.assertTrue(payload["mail_assessment"]["accepted_with_cve"])
        self.assertEqual(payload["pipeline_followup_applied"]["cve"], "CVE-2026-55555")
        self.assertEqual(payload["pipeline_followup_applied"]["action"], "accepted_with_cve")
        followup_mock.assert_called_once()

    def test_main_email_source_does_not_create_notion_mail_record(self):
        body_path = self.tmp / "mail.txt"
        body_path.write_text("security follow-up", encoding="utf-8")

        with mock.patch.object(
            self.module,
            "summarize_email_natural_language",
            return_value="普通漏洞沟通邮件",
        ), mock.patch.object(
            self.module,
            "update_mail_todo_memory",
            return_value={"updated": False, "path": str(self.tmp / "memory" / "MAIL_TODO.md"), "summary_zh": "", "reason": "no-update-needed"},
        ), mock.patch.object(
            self.module,
            "assess_email_acceptance",
            return_value={"action": "none", "accepted_with_cve": False, "cve": "", "summary_zh": "", "reason": "mail needs no direct status update"},
        ), mock.patch.object(
            self.module,
            "is_vulnerability_related",
            return_value=True,
        ), mock.patch.object(
            self.module,
            "apply_pipeline_email_followup",
            return_value={"updated": False, "reason": "no-followup-action", "action": "none", "cve": ""},
        ), mock.patch.object(self.module, "sync_record") as sync_record_mock, mock.patch.object(
            sys,
            "argv",
            [
                "notion_vuln_sync.py",
                "--source",
                "email",
                "--subject",
                "subject",
                "--sender",
                "sender",
                "--body-file",
                str(body_path),
            ],
        ):
            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = self.module.main()

        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["source"], "email")
        self.assertTrue(payload["ok"])
        sync_record_mock.assert_not_called()

    def test_main_email_skipped_still_returns_mail_summary(self):
        body_path = self.tmp / "mail.txt"
        body_path.write_text("hello this is a harmless smoke test", encoding="utf-8")

        with mock.patch.object(
            self.module,
            "summarize_email_natural_language",
            return_value="发件人发来一封普通测试邮件，内容是冒烟验证。",
        ), mock.patch.object(
            self.module,
            "update_mail_todo_memory",
            return_value={
                "updated": False,
                "path": str(self.tmp / "memory" / "MAIL_TODO.md"),
                "summary_zh": "",
                "reason": "no-update-needed",
            },
        ), mock.patch.object(
            self.module,
            "assess_email_acceptance",
            return_value={
                "action": "none",
                "accepted_with_cve": False,
                "cve": "",
                "summary_zh": "",
                "reason": "not a vulnerability acceptance",
            },
        ), mock.patch.object(
            self.module,
            "is_vulnerability_related",
            return_value=False,
        ), mock.patch.object(sys, "argv", [
            "notion_vuln_sync.py",
            "--source",
            "email",
            "--subject",
            "subject",
            "--sender",
            "sender",
            "--body-file",
            str(body_path),
        ]):
            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = self.module.main()

        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["skipped"])
        self.assertEqual(payload["reason"], "not-vulnerability-related")
        self.assertEqual(payload["mail_summary"], "发件人发来一封普通测试邮件，内容是冒烟验证。")
        self.assertFalse(payload["mail_todo_update"]["updated"])

    def test_main_email_rejected_followup_still_updates_when_keyword_filter_misses(self):
        body_path = self.tmp / "mail.txt"
        body_path.write_text(
            "The documented control API behavior does not appear to be surprising.",
            encoding="utf-8",
        )

        with mock.patch.object(
            self.module,
            "summarize_email_natural_language",
            return_value="维护者明确表示该行为不按漏洞受理。",
        ), mock.patch.object(
            self.module,
            "update_mail_todo_memory",
            return_value={
                "updated": False,
                "path": str(self.tmp / "memory" / "MAIL_TODO.md"),
                "summary_zh": "",
                "reason": "no-update-needed",
            },
        ), mock.patch.object(
            self.module,
            "assess_email_acceptance",
            return_value={
                "action": "rejected",
                "accepted_with_cve": False,
                "cve": "",
                "summary_zh": "维护者明确表示这不是需要受理的安全漏洞。",
                "reason": "mail says the behavior is not surprising",
            },
        ), mock.patch.object(
            self.module,
            "is_vulnerability_related",
            return_value=False,
        ), mock.patch.object(
            self.module,
            "apply_pipeline_email_followup",
            return_value={
                "updated": True,
                "action": "rejected",
                "artifact": "/tmp/VULN.md",
                "run_id": "run-apisix",
                "vuln_id": "VULN-001",
                "repo": "apache/apisix",
            },
        ) as followup_mock, mock.patch.object(sys, "argv", [
            "notion_vuln_sync.py",
            "--source",
            "email",
            "--subject",
            "[SECURITY][apache/apisix] Unauthenticated Access to APISIX Control API Exposes Routes and Maintenance Actions",
            "--sender",
            "security@apache.org",
            "--body-file",
            str(body_path),
        ]):
            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = self.module.main()

        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["source"], "email")
        self.assertEqual(payload["mail_assessment"]["action"], "rejected")
        self.assertEqual(payload["pipeline_followup_applied"]["action"], "rejected")
        followup_mock.assert_called_once()

    def test_apply_pipeline_email_followup_marks_advisory_requested(self):
        artifact = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-004.md"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("# VULN-004", encoding="utf-8")
        self.module.save_state(
            {
                "version": 1,
                "records": {
                    "strapi-test": {
                        "page_id": "page-1",
                        "title": "Strapi test",
                        "artifact": str(artifact),
                        "data_source_id": "ds-1",
                        "status": "完成",
                        "cve": "漏洞已提交",
                        "cnnd": "待提交",
                    }
                },
            }
        )

        updates = []

        def fake_update(target_artifact, *, status=None, cve=None, cnnd=None):
            updates.append((target_artifact, status, cve, cnnd))
            return {"ok": True, "status": "完成", "cve": cve, "cnnd": "待提交"}

        with mock.patch.object(
            self.module,
            "choose_pipeline_record_with_agent",
            return_value={
                "decision": "match",
                "artifact": str(artifact),
                "reason": "subject clearly references the original Strapi disclosure",
                "confidence": 0.96,
                "candidate": {
                    "run_id": "run-1",
                    "repo": "strapi/strapi",
                    "vuln_id": "VULN-004",
                    "subject": "[SECURITY][strapi/strapi] Strapi Email Confirmation Tokens Do Not Expire",
                },
            },
        ), mock.patch.object(self.module, "update_record_submission_status", side_effect=fake_update):
            result = self.module.apply_pipeline_email_followup(
                "Re: [SECURITY][strapi/strapi] Strapi Email Confirmation Tokens Do Not Expire",
                "security@strapi.io",
                "All vulnerability reports should be submitted via the GitHub advisory system.",
                {"action": "advisory_requested", "accepted_with_cve": False, "cve": ""},
            )

        self.assertTrue(result["updated"])
        self.assertEqual(result["action"], "advisory_requested")
        self.assertEqual(updates, [(str(artifact), None, "需改用 GitHub Advisory 提交", None)])

    def test_assess_email_acceptance_forces_advisory_requested_on_strapi_template(self):
        body = (
            "Hello,\n\n"
            "Per our Security Policy: https://github.com/strapi/strapi/blob/develop/SECURITY.md "
            "all vulnerability reports should be submitted via the GitHub advisory system.\n\n"
            "Please note this response is not a confirmation nor validation of the report.\n"
        )

        with mock.patch.object(self.module, "run_codex_match_prompt") as codex_mock:
            result = self.module.assess_email_acceptance(
                "Re: [SECURITY][strapi/strapi] Strapi Remote URL Upload Can Exhaust Memory Without Content-Length",
                "security@strapi.io",
                body,
            )

        codex_mock.assert_not_called()
        self.assertEqual(result["action"], "advisory_requested")
        self.assertFalse(result["accepted_with_cve"])
        self.assertEqual(result["cve"], "")
        self.assertEqual(result["reason"], "matched-explicit-advisory-request-template")

    def test_apply_pipeline_email_followup_marks_rejected(self):
        artifact = self.tmp / "reports" / "auto-run" / "vulns" / "VULN-001.md"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("# VULN-001", encoding="utf-8")
        self.module.save_state(
            {
                "version": 1,
                "records": {
                    "jenkins-test": {
                        "page_id": "page-1",
                        "title": "Jenkins test",
                        "artifact": str(artifact),
                        "data_source_id": "ds-1",
                        "status": "完成",
                        "cve": "漏洞已提交",
                        "cnnd": "待提交",
                    }
                },
            }
        )

        updates = []

        def fake_update(target_artifact, *, status=None, cve=None, cnnd=None):
            updates.append((target_artifact, status, cve, cnnd))
            return {"ok": True, "status": "完成", "cve": cve, "cnnd": "待提交"}

        with mock.patch.object(
            self.module,
            "choose_pipeline_record_with_agent",
            return_value={
                "decision": "match",
                "artifact": str(artifact),
                "reason": "mail quotes the original Jenkins disclosure summary",
                "confidence": 0.98,
                "candidate": {
                    "run_id": "run-1",
                    "repo": "jenkinsci/jenkins",
                    "vuln_id": "VULN-001",
                    "subject": "[SECURITY][jenkinsci/jenkins] Unauthenticated HTTP CLI Fallback Thread Exhaustion DoS",
                },
            },
        ), mock.patch.object(self.module, "update_record_submission_status", side_effect=fake_update):
            result = self.module.apply_pipeline_email_followup(
                "Re: [SECURITY][jenkinsci/jenkins] Unauthenticated HTTP CLI Fallback Thread Exhaustion DoS",
                "security@jenkins.io",
                "We do not currently consider it a vulnerability.",
                {"action": "rejected", "accepted_with_cve": False, "cve": ""},
            )

        self.assertTrue(result["updated"])
        self.assertEqual(result["action"], "rejected")
        self.assertEqual(updates, [(str(artifact), None, "已拒绝", None)])

    def test_update_mail_todo_memory_writes_markdown_when_agent_requests_update(self):
        todo_path = self.tmp / "memory" / "MAIL_TODO.md"
        self.module.MAIL_TODO_PATH = todo_path
        todo_path.parent.mkdir(parents=True, exist_ok=True)
        todo_path.write_text("# 邮件长期待办\n\n## 活跃待办\n\n- 暂无\n", encoding="utf-8")

        with mock.patch.object(
            self.module,
            "run_codex_match_prompt",
            return_value={
                "should_update": True,
                "summary_zh": "已加入一条需要补充复现材料的长期待办。",
                "reason": "maintainer asked for more details",
                "updated_markdown": "# 邮件长期待办\n\n## 活跃待办\n\n- 给维护者补充复现材料\n",
            },
        ):
            result = self.module.update_mail_todo_memory(
                "Need more details",
                "security@example.com",
                "Please send clearer reproduction steps.",
            )

        self.assertTrue(result["updated"])
        self.assertIn("补充复现材料", todo_path.read_text(encoding="utf-8"))

    def test_run_codex_match_prompt_extracts_json_from_mixed_stdout(self):
        self.module.STATE_DIR = self.tmp / "state" / "notion_vuln_sync"
        self.module.STATE_FILE = self.module.STATE_DIR / "index.json"
        self.module.LOCK_FILE = self.module.STATE_DIR / ".lock"
        self.module.VULN_PIPELINE_CONFIG_FILE = self.tmp / "state" / "vuln_pipeline" / "config.json"
        self.module.VULN_PIPELINE_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.module.VULN_PIPELINE_CONFIG_FILE.write_text(json.dumps({"codex_base_url": "http://relay.internal/v1"}), encoding="utf-8")

        proc = mock.Mock(returncode=0, stdout='codex\\n{"decision":"match","artifact":"/tmp/x","confidence":0.9,"reason":"ok"}\\n', stderr="")
        with mock.patch.object(self.module.subprocess, "run", return_value=proc):
            result = self.module.run_codex_match_prompt("prompt")

        self.assertEqual(result["decision"], "match")
        self.assertEqual(result["artifact"], "/tmp/x")

    def test_main_pipeline_source_returns_sync_result(self):
        vuln_dir = self.tmp / "reports" / "run-1" / "vulns"
        vuln_dir.mkdir(parents=True, exist_ok=True)
        vuln_file = vuln_dir / "VULN-001.md"
        vuln_file.write_text("# VULN-001\n", encoding="utf-8")

        with mock.patch.object(
            self.module,
            "build_pipeline_record",
            return_value={
                "title": "Pipeline Vuln",
                "source": "pipeline",
                "key": "pipeline-key",
                "fingerprint": "fp",
                "category": "WEB",
                "status": "完成",
                "severity": "高危",
                "cve": "未发送",
                "cnnd": "待提交",
                "tags": [],
                "preview": "",
                "icon": {"type": "emoji", "emoji": "🚨"},
                "parent_blocks": [],
                "child_pages": {},
            },
        ), mock.patch.object(
            self.module,
            "sync_record",
            return_value={"ok": True, "verified": True, "title": "Pipeline Vuln", "key": "pipeline-key"},
        ), mock.patch.object(sys, "argv", [
            "notion_vuln_sync.py",
            "--source",
            "pipeline",
            "--vuln-file",
            str(vuln_file),
            "--repo",
            "strapi/strapi",
            "--repo-dir",
            str(self.tmp / "targets" / "strapi__strapi"),
        ]):
            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = self.module.main()

        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["title"], "Pipeline Vuln")
        self.assertEqual(payload["key"], "pipeline-key")


if __name__ == "__main__":
    unittest.main()
