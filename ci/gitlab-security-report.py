#!/usr/bin/env python3
"""Reshape Trivy and gitleaks JSON into a GitLab security report (schema 15.2.2).

The Security dashboard ingests only reports named by artifacts:reports. The
pipeline already runs Trivy and gitleaks and judges them in check-trivy.py and
the gitleaks job; this script does not decide pass or fail. It writes the
report GitLab stores as vulnerabilities. Secret values from gitleaks are not
copied.

Exit codes:
  0  report written
  1  no readable scanner output

Usage:
  gitlab-security-report.py dependency-scanning trivy.json -o gl-dependency-scanning-report.json
  gitlab-security-report.py container-scanning trivy-glibc-amd64.json -o gl-container-scanning-report.json --registry-image "$CI_REGISTRY_IMAGE"
  gitlab-security-report.py secret-detection gitleaks-git.json gitleaks-dir.json -o gl-secret-detection-report.json --commit "$CI_COMMIT_SHA"
"""

import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "15.2.2"
NAMESPACE = uuid.UUID("8b5c1e2a-4d3f-5a6b-9c7d-0e1f2a3b4c5d")
SEVERITY = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "UNKNOWN": "Unknown",
    "INFO": "Info",
}
KIND = {
    "dependency-scanning": "dependency_scanning",
    "container-scanning": "container_scanning",
    "secret-detection": "secret_detection",
}


def tool_version(name: str) -> str:
    lock = Path(__file__).resolve().parent / "tools.lock"
    for line in lock.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts and parts[0] == name and len(parts) > 1:
            return parts[1]
    return "unknown"


def stamp(now: str) -> str:
    if now:
        return now
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def relative(path: str) -> str:
    path = (path or "").replace("\\", "/").strip()
    roots = [os.environ.get("CI_PROJECT_DIR", ""), os.getcwd()]
    for root in roots:
        root = root.replace("\\", "/").rstrip("/")
        if root and path.startswith(root + "/"):
            return path[len(root) + 1:] or "unknown"
    return path or "unknown"


def load_documents(paths: list[str]) -> list[tuple[str, object]]:
    loaded = []
    for raw in paths:
        path = Path(raw)
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"gitlab-security-report: unreadable {path}: {exc}", file=sys.stderr)
            return []
        if data is None:
            data = []
        loaded.append((path.name, data))
    return loaded


def identifier_type(vuln_id: str) -> str:
    token = vuln_id.split("-", 1)[0].lower()
    return token or "trivy"


def short_name(text: str, fallback: str) -> str:
    name = (text or "").strip() or fallback
    return name[:255]


def operating_system(target: str) -> str:
    if " (" in target and target.endswith(")"):
        inner = target[target.rfind("(") + 1:-1].strip()
        if inner:
            return inner[:255]
    return "unknown"


def container_image(source_name: str, registry: str) -> str:
    if source_name.startswith("trivy-") and source_name.endswith(".json"):
        ident = source_name[len("trivy-"):-len(".json")]
        digest_path = Path("digests") / ident
        if digest_path.is_file():
            digest = digest_path.read_text(encoding="utf-8").strip()
            if digest and registry:
                return f"{registry}@{digest}"[:255]
            if digest:
                return digest[:255]
    if registry:
        return registry[:255]
    return source_name[:255] or "unknown"


def trivy_findings(documents: list[tuple[str, object]], scan_type: str, registry: str) -> list[dict]:
    findings = []
    seen = set()
    for source_name, data in documents:
        if not isinstance(data, dict):
            continue
        image = container_image(source_name, registry) if scan_type == "container_scanning" else ""
        for result in data.get("Results") or []:
            target = result.get("Target") or ""
            file_name = relative(target.split(" (", 1)[0].strip())
            system = operating_system(target)
            for vuln in result.get("Vulnerabilities") or []:
                vuln_id = str(vuln.get("VulnerabilityID") or "").strip()
                package = str(vuln.get("PkgName") or "").strip()
                version = str(vuln.get("InstalledVersion") or "unknown").strip() or "unknown"
                if not vuln_id or not package:
                    continue
                where = image if scan_type == "container_scanning" else file_name
                key = (vuln_id, package, version, where)
                if key in seen:
                    continue
                seen.add(key)
                location: dict = {
                    "dependency": {"package": {"name": package}, "version": version},
                }
                if scan_type == "container_scanning":
                    location["operating_system"] = system
                    location["image"] = image or "unknown"
                else:
                    location["file"] = file_name or "unknown"
                identifiers = [{
                    "type": identifier_type(vuln_id),
                    "name": vuln_id[:255],
                    "value": vuln_id[:255],
                }]
                for cwe in vuln.get("CweIDs") or []:
                    cwe_id = str(cwe).strip()
                    if not cwe_id:
                        continue
                    value = cwe_id.split("-", 1)[1] if cwe_id.upper().startswith("CWE-") else cwe_id
                    identifiers.append({"type": "cwe", "name": cwe_id[:255], "value": value[:255]})
                description = str(vuln.get("Description") or vuln.get("Title") or vuln_id).strip() or vuln_id
                item = {
                    "id": str(uuid.uuid5(NAMESPACE, "|".join(key))),
                    "name": short_name(str(vuln.get("Title") or ""), vuln_id),
                    "description": description[:4000],
                    "severity": SEVERITY.get(str(vuln.get("Severity") or "").upper(), "Unknown"),
                    "identifiers": identifiers,
                    "location": location,
                }
                fixed = str(vuln.get("FixedVersion") or "").strip()
                if fixed:
                    item["solution"] = f"Upgrade {package} to {fixed}."[:7000]
                url = str(vuln.get("PrimaryURL") or "").strip()
                if url.startswith("http://") or url.startswith("https://"):
                    item["links"] = [{"url": url}]
                findings.append(item)
    return findings


def secret_findings(documents: list[tuple[str, object]], commit: str) -> list[dict]:
    raw = []
    for _source, data in documents:
        if isinstance(data, dict):
            rows = data.get("findings") or data.get("Results") or []
        elif isinstance(data, list):
            rows = data
        else:
            rows = []
        raw.extend(row for row in rows if isinstance(row, dict))
    chosen: dict[tuple, dict] = {}
    for row in raw:
        rule = str(row.get("RuleID") or "").strip()
        if not rule:
            continue
        file_name = relative(str(row.get("File") or ""))
        line = row.get("StartLine") or 0
        try:
            line_no = int(line)
        except (TypeError, ValueError):
            line_no = 0
        sha = str(row.get("Commit") or "").strip() or commit
        if not sha:
            continue
        key = (rule, file_name, line_no)
        current = chosen.get(key)
        if current is not None and current.get("Commit") and not row.get("Commit"):
            continue
        chosen[key] = row
    findings = []
    for (rule, file_name, line_no), row in chosen.items():
        sha = str(row.get("Commit") or "").strip() or commit
        description = str(row.get("Description") or rule).strip()
        location: dict = {"commit": {"sha": sha}}
        if file_name and file_name != "unknown":
            location["file"] = file_name
        if line_no > 0:
            location["start_line"] = line_no
        findings.append({
            "id": str(uuid.uuid5(NAMESPACE, f"secret|{rule}|{file_name}|{line_no}|{sha}")),
            "name": short_name(description, rule),
            "description": description[:4000] or rule,
            "severity": "Critical",
            "identifiers": [{"type": "gitleaks_rule_id", "name": rule[:255], "value": rule[:255]}],
            "location": location,
        })
    return findings


def scanner_block(scan_type: str) -> dict:
    if scan_type == "secret_detection":
        tool, vendor = "gitleaks", "Gitleaks"
    else:
        tool, vendor = "trivy", "Aqua Security"
    block = {
        "id": tool,
        "name": "Gitleaks" if tool == "gitleaks" else "Trivy",
        "version": tool_version(tool),
        "vendor": {"name": vendor},
    }
    return block


def build(kind: str, documents: list[tuple[str, object]], commit: str, registry: str, now: str) -> dict:
    scan_type = KIND[kind]
    if scan_type == "secret_detection":
        findings = secret_findings(documents, commit)
    else:
        findings = trivy_findings(documents, scan_type, registry)
    rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unknown": 4, "Info": 5}
    findings.sort(key=lambda item: (rank.get(item["severity"], 9), item["name"], item["id"]))
    when = stamp(now)
    tool = scanner_block(scan_type)
    return {
        "version": SCHEMA_VERSION,
        "scan": {
            "analyzer": tool,
            "scanner": tool,
            "type": scan_type,
            "start_time": when,
            "end_time": when,
            "status": "success",
        },
        "vulnerabilities": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("kind", choices=sorted(KIND))
    parser.add_argument("inputs", nargs="+")
    parser.add_argument("-o", "--output", required=True)
    parser.add_argument("--commit", default="")
    parser.add_argument("--registry-image", default="")
    parser.add_argument("--now", default="", help="scan timestamp, yyyy-mm-ddThh:mm:ss")
    args = parser.parse_args()

    documents = load_documents(args.inputs)
    if not documents:
        print("gitlab-security-report: no readable scanner output", file=sys.stderr)
        return 1
    report = build(args.kind, documents, args.commit, args.registry_image, args.now)
    Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"gitlab-security-report: {args.output}: {len(report['vulnerabilities'])} findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
