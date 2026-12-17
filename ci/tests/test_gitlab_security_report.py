"""Tests for ci/gitlab-security-report.py.

The report is what GitLab ingests into the Security dashboard. A leaked secret
value must not be copied into it, and a missing scan must not look like a
clean one.
"""

import contextlib
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest

CI = pathlib.Path(__file__).resolve().parent.parent


def load():
    spec = importlib.util.spec_from_file_location("gitlab_security_report", CI / "gitlab-security-report.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


report = load()


def run_main(argv) -> int:
    old = sys.argv
    sys.argv = ["x", *argv]
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return report.main()
    finally:
        sys.argv = old


class Report(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = pathlib.Path(self.tmp.name)
        self.previous = pathlib.Path.cwd()
        os_chdir = __import__("os").chdir
        os_chdir(self.dir)
        self.addCleanup(os_chdir, self.previous)

    def write(self, name: str, data) -> str:
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def test_dependency_finding_uses_the_lockfile_and_the_advisory_id(self):
        path = self.write("trivy.json", {"Results": [{
            "Target": "Cargo.lock",
            "Vulnerabilities": [{
                "VulnerabilityID": "RUSTSEC-2024-0001",
                "PkgName": "time",
                "InstalledVersion": "0.1.45",
                "FixedVersion": "0.2.23",
                "Severity": "HIGH",
                "Title": "Segmentation fault",
                "PrimaryURL": "https://rustsec.org/advisories/RUSTSEC-2024-0001",
                "CweIDs": ["CWE-476"],
            }],
        }]})
        out = self.dir / "gl.json"
        self.assertEqual(run_main([
            "dependency-scanning", path, "-o", str(out), "--now", "2026-12-18T00:00:00",
        ]), 0)
        body = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(body["version"], "15.2.2")
        self.assertEqual(body["scan"]["type"], "dependency_scanning")
        self.assertEqual(body["scan"]["status"], "success")
        self.assertEqual(body["scan"]["scanner"]["id"], "trivy")
        finding = body["vulnerabilities"][0]
        self.assertEqual(finding["severity"], "High")
        self.assertEqual(finding["location"]["file"], "Cargo.lock")
        self.assertEqual(finding["location"]["dependency"]["package"]["name"], "time")
        self.assertEqual(finding["location"]["dependency"]["version"], "0.1.45")
        self.assertEqual(finding["identifiers"][0]["type"], "rustsec")
        self.assertEqual(finding["identifiers"][1], {"type": "cwe", "name": "CWE-476", "value": "476"})
        self.assertEqual(finding["links"], [{"url": "https://rustsec.org/advisories/RUSTSEC-2024-0001"}])
        self.assertIn("0.2.23", finding["solution"])

    def test_container_finding_names_the_image_and_the_os(self):
        digest = self.dir / "digests" / "glibc-amd64"
        digest.parent.mkdir(parents=True)
        digest.write_text("sha256:abc\n", encoding="utf-8")
        path = self.write("trivy-glibc-amd64.json", {"Results": [{
            "Target": "rustryx (debian 13.2)",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2024-1",
                "PkgName": "libssl3",
                "InstalledVersion": "3.0.0",
                "Severity": "CRITICAL",
            }],
        }]})
        out = self.dir / "gl.json"
        self.assertEqual(run_main([
            "container-scanning", path, "-o", str(out),
            "--registry-image", "registry.example/rustryx",
            "--now", "2026-12-18T00:00:00",
        ]), 0)
        finding = json.loads(out.read_text(encoding="utf-8"))["vulnerabilities"][0]
        self.assertEqual(finding["severity"], "Critical")
        self.assertEqual(finding["location"]["operating_system"], "debian 13.2")
        self.assertEqual(finding["location"]["image"], "registry.example/rustryx@sha256:abc")
        self.assertNotIn("file", finding["location"])

    def test_secret_value_is_not_copied(self):
        leaked = "super-secret-value"
        path = self.write("gitleaks.json", [
            {
                "RuleID": "generic-api-key",
                "Description": "Generic API Key",
                "File": "config.env",
                "StartLine": 4,
                "Commit": "a" * 40,
                "Secret": leaked,
                "Match": f"token={leaked}",
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Generic API Key",
                "File": "config.env",
                "StartLine": 4,
                "Secret": leaked,
            },
        ])
        out = self.dir / "gl.json"
        self.assertEqual(run_main([
            "secret-detection", path, "-o", str(out),
            "--commit", "b" * 40,
            "--now", "2026-12-18T00:00:00",
        ]), 0)
        text = out.read_text(encoding="utf-8")
        self.assertNotIn(leaked, text)
        body = json.loads(text)
        self.assertEqual(len(body["vulnerabilities"]), 1)
        finding = body["vulnerabilities"][0]
        self.assertEqual(finding["location"]["file"], "config.env")
        self.assertEqual(finding["location"]["start_line"], 4)
        self.assertEqual(finding["location"]["commit"]["sha"], "a" * 40)
        self.assertEqual(finding["identifiers"][0]["type"], "gitleaks_rule_id")
        self.assertEqual(body["scan"]["type"], "secret_detection")

    def test_clean_scan_is_an_empty_successful_report(self):
        path = self.write("trivy.json", {"Results": [{"Target": "Cargo.lock", "Vulnerabilities": None}]})
        out = self.dir / "gl.json"
        self.assertEqual(run_main([
            "dependency-scanning", path, "-o", str(out), "--now", "2026-12-18T00:00:00",
        ]), 0)
        body = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(body["vulnerabilities"], [])
        self.assertEqual(body["scan"]["status"], "success")

    def test_missing_scan_is_not_a_clean_report(self):
        out = self.dir / "gl.json"
        self.assertEqual(run_main([
            "dependency-scanning", str(self.dir / "absent.json"), "-o", str(out),
        ]), 1)
        self.assertFalse(out.exists())

    def test_duplicate_findings_collapse(self):
        path = self.write("trivy.json", {"Results": [
            {"Target": "Cargo.lock", "Vulnerabilities": [
                {"VulnerabilityID": "CVE-1", "PkgName": "libc", "InstalledVersion": "1", "Severity": "LOW"},
                {"VulnerabilityID": "CVE-1", "PkgName": "libc", "InstalledVersion": "1", "Severity": "LOW"},
            ]},
        ]})
        out = self.dir / "gl.json"
        self.assertEqual(run_main([
            "dependency-scanning", path, "-o", str(out), "--now", "2026-12-18T00:00:00",
        ]), 0)
        self.assertEqual(len(json.loads(out.read_text(encoding="utf-8"))["vulnerabilities"]), 1)


if __name__ == "__main__":
    unittest.main()
