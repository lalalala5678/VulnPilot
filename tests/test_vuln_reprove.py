import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_vuln_reprove_module():
    spec = importlib.util.spec_from_file_location("vuln_reprove_under_test", ROOT / "scripts" / "vuln_reprove.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class VulnReproveTests(unittest.TestCase):
    def setUp(self):
        self.module = load_vuln_reprove_module()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.report_dir = self.tmp / "report"
        self.repo_dir = self.tmp / "repo"
        (self.report_dir / "vulns").mkdir(parents=True, exist_ok=True)
        self.repo_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _write_vuln(self, name: str, proof: dict) -> Path:
        vuln_path = self.report_dir / "vulns" / f"{name}.md"
        proof_path = self.report_dir / "vulns" / f"{name}.proof.json"
        vuln_path.write_text(f"# {name}\n", encoding="utf-8")
        proof_path.write_text(json.dumps(proof, ensure_ascii=False, indent=2), encoding="utf-8")
        return proof_path

    def test_load_and_prepare_proof_normalizes_command_alias(self):
        proof_path = self._write_vuln(
            "VULN-001",
            {
                "vuln_id": "VULN-001",
                "title": "alias",
                "severity": "high",
                "validation_type": "live",
                "commands": [
                    {
                        "phase": "baseline",
                        "command": "printf 'HTTP/1.1 401 Unauthorized\\n'",
                    }
                ],
                "expected_matchers": [],
                "evidence_files": [],
            },
        )

        proof, changed = self.module.load_and_prepare_proof(proof_path, normalize=True)

        self.assertTrue(changed)
        self.assertEqual(proof["commands"][0]["shell"], "printf 'HTTP/1.1 401 Unauthorized\\n'")
        self.assertNotIn("command", proof["commands"][0])
        persisted = json.loads(proof_path.read_text(encoding="utf-8"))
        self.assertIn("shell", persisted["commands"][0])

    def test_evaluate_proof_accepts_phase_matcher_groups(self):
        proof_path = self._write_vuln(
            "VULN-002",
            {
                "vuln_id": "VULN-002",
                "title": "phase matchers",
                "severity": "high",
                "validation_type": "live",
                "commands": [
                    {
                        "phase": "baseline",
                        "command": "printf 'HTTP/1.1 401 Unauthorized\\n'",
                    },
                    {
                        "phase": "exploit",
                        "command": "printf '# Apache SeaTunnel\\n'",
                    },
                ],
                "expected_matchers": [
                    {
                        "phase": "baseline",
                        "matchers": ["HTTP/1.1 401 Unauthorized"],
                    },
                    {
                        "phase": "exploit",
                        "matchers": ["# Apache SeaTunnel"],
                    },
                ],
                "evidence_files": [],
            },
        )

        result = self.module.evaluate_proof(proof_path, self.report_dir, self.repo_dir)

        self.assertTrue(result["passed"])
        self.assertEqual([item["phase"] for item in result["proof_matchers"]], ["baseline", "exploit"])

    def test_validate_report_reports_normalized_proofs(self):
        self._write_vuln(
            "VULN-003",
            {
                "vuln_id": "VULN-003",
                "title": "normalize report",
                "severity": "medium",
                "validation_type": "live",
                "commands": [
                    {
                        "phase": "baseline",
                        "command": "printf 'ok\\n'",
                    }
                ],
                "expected_matchers": [],
                "evidence_files": [],
            },
        )

        summary = self.module.validate_report(self.report_dir, self.repo_dir, normalize=True)

        self.assertTrue(summary["ok"])
        self.assertEqual(summary["validated_vulns"], ["VULN-003"])
        self.assertEqual(summary["normalized_proofs"], ["VULN-003.proof.json"])


if __name__ == "__main__":
    unittest.main()
