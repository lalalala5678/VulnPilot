import tempfile
import unittest
from pathlib import Path

from scripts import disclosure_route


class DisclosureRouteTests(unittest.TestCase):
    def test_choose_route_prefers_org_default_over_third_party_security_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp)
            third_party = repo_dir / "contrib" / "openblas"
            third_party.mkdir(parents=True, exist_ok=True)
            (third_party / "SECURITY.md").write_text(
                "\n".join(
                    [
                        "Defects found in the reference implementation of LAPACK",
                        "should be reported to lapack@icl.itk.edu",
                    ]
                ),
                encoding="utf-8",
            )

            route = disclosure_route.choose_route("apache/doris", repo_dir)

            self.assertEqual(route["recipient_email"], "security@apache.org")
            self.assertEqual(route["source_type"], "framework_default")


if __name__ == "__main__":
    unittest.main()
