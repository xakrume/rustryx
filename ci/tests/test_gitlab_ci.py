"""Tests for ci/check-gitlab-ci.py (needs PyYAML, skipped without it)."""

import contextlib
import importlib.util
import io
import pathlib
import re
import tempfile
import unittest

try:
    import yaml  # noqa: F401
except ImportError:  # pragma: no cover - environment dependent
    yaml = None

CI = pathlib.Path(__file__).resolve().parent.parent
ROOT = CI.parent

GOOD = """
stages: [lint, test, code-security, build, image-security, publish]
lint:
  stage: lint
  interruptible: true
  script: [echo]
test:
  stage: test
  interruptible: true
  script: [echo]
image-security:
  stage: image-security
  script: [echo]
"""


def load():
    spec = importlib.util.spec_from_file_location("check_gitlab_ci", CI / "check-gitlab-ci.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipIf(yaml is None, "PyYAML is not installed")
class GitlabCi(unittest.TestCase):
    def check(self, text: str) -> int:
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / ".gitlab-ci.yml"
            path.write_text(text, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return module.main(str(path))

    def test_committed_file_passes(self):
        self.assertEqual(self.check((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")), 0)

    def test_minimal_valid_file_passes(self):
        self.assertEqual(self.check(GOOD), 0)

    def test_must_not_accept_a_job_in_an_undeclared_stage(self):
        self.assertEqual(self.check(GOOD + "extra:\n  stage: deploy\n  script: [echo]\n"), 1)

    def test_must_not_accept_a_missing_required_stage(self):
        self.assertEqual(self.check(GOOD.replace("publish]", "]").replace("[lint, test, code-security, build, image-security, ]", "[lint, test, code-security, build, image-security]")), 1)

    def test_must_not_accept_allow_failure_without_the_observation_marker(self):
        self.assertEqual(self.check(GOOD.replace("  script: [echo]\nimage", "  script: [echo]\n  allow_failure: true\nimage", 1)), 1)

    def test_must_not_let_image_security_fail(self):
        self.assertEqual(self.check(GOOD + "  allow_failure: true # OBSERVATION MODE\n"), 1)

    def test_must_not_accept_a_lint_job_that_cannot_be_cancelled(self):
        self.assertEqual(self.check(GOOD.replace("  interruptible: true\n", "", 1)), 1)

    def test_committed_file_schedules_nightly_fuzz_and_audit(self):
        text = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        doc = yaml.safe_load(text)
        sources = [rule.get("if", "") for rule in doc["workflow"]["rules"]]
        self.assertTrue(any('CI_PIPELINE_SOURCE == "schedule"' in item for item in sources))
        self.assertIn("fuzz", doc)
        self.assertEqual(doc["fuzz"]["stage"], "nightly")
        self.assertNotIn("allow_failure", doc["fuzz"])
        self.assertIn("ci/run-fuzz-nightly.sh", "\n".join(doc["fuzz"]["script"]))
        self.assertEqual(doc["fuzz"]["artifacts"]["when"], "on_failure")
        self.assertIn("fuzz-crashes/", doc["fuzz"]["artifacts"]["paths"])
        # nightly is after code-security: without needs: [] a red cargo-audit
        # skips fuzz for the whole night.
        self.assertEqual(doc["fuzz"].get("needs"), [])
        audit_rules = [rule.get("if", "") for rule in doc["cargo-audit"]["rules"]]
        self.assertTrue(any('CI_PIPELINE_SOURCE == "schedule"' in item for item in audit_rules))
        self.assertNotIn("allow_failure", doc["cargo-audit"])

    def test_must_not_rebuild_or_publish_on_a_night_run(self):
        doc = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        nightly = ["cargo-audit", "fuzz"]
        self.assertEqual(jobs_for(doc, schedule_on_default()), nightly)
        self.assertEqual(jobs_for(doc, web_nightly_on_default()), nightly)
        self.assertEqual(jobs_for(doc, merge_request_pipeline()), MERGE_REQUEST_JOBS)


# Jobs GitLab would add for a merge request pipeline of the committed file.
# Publishing jobs stay off: they match only the default branch or a release tag.
MERGE_REQUEST_JOBS = [
    "architecture",
    "build-amd64",
    "cargo-audit",
    "cargo-deny",
    "client-scenarios",
    "coverage-gate",
    "dependency-report",
    "dependency-scan",
    "fixtures",
    "lint",
    "sbom",
    "secret-detection",
    "secret-report",
    "test",
    "ui",
]

RESERVED = {
    "stages",
    "workflow",
    "variables",
    "default",
    "include",
    "image",
    "services",
    "cache",
    "before_script",
    "after_script",
}

_IF_TOKEN = re.compile(
    r"\s*(?:"
    r"(?P<var>\$[A-Za-z_][A-Za-z0-9_]*)|"
    r'(?P<str>"(?:\\.|[^"\\])*")|'
    r"(?P<regex>/(?:\\.|[^/\\])*/)|"
    r"(?P<op>==|!=|=~|&&|\|\||!|\(|\))"
    r")"
)


def schedule_on_default():
    return {
        "CI_PIPELINE_SOURCE": "schedule",
        "CI_COMMIT_BRANCH": "main",
        "CI_DEFAULT_BRANCH": "main",
        "CI_COMMIT_TAG": "",
        "NIGHTLY": "",
    }


def web_nightly_on_default():
    return {
        "CI_PIPELINE_SOURCE": "web",
        "CI_COMMIT_BRANCH": "main",
        "CI_DEFAULT_BRANCH": "main",
        "CI_COMMIT_TAG": "",
        "NIGHTLY": "1",
    }


def merge_request_pipeline():
    # GitLab leaves CI_COMMIT_BRANCH empty on a merge request pipeline.
    return {
        "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_COMMIT_BRANCH": "",
        "CI_DEFAULT_BRANCH": "main",
        "CI_COMMIT_TAG": "",
        "NIGHTLY": "",
    }


def jobs_for(doc, overlay):
    env = pipeline_variables(doc, overlay)
    names = []
    for name, raw in doc.items():
        if name in RESERVED or str(name).startswith(".") or not isinstance(raw, dict):
            continue
        if job_included(resolve_job(doc, name), env):
            names.append(name)
    return sorted(names)


def pipeline_variables(doc, overlay):
    env = {}
    for key, value in (doc.get("variables") or {}).items():
        env[str(key)] = "" if value is None else str(value)
    env.update({str(key): "" if value is None else str(value) for key, value in overlay.items()})
    return env


def resolve_job(doc, name, seen=None):
    seen = set() if seen is None else seen
    if name in seen:
        raise ValueError(f"circular extends at {name}")
    seen.add(name)
    job = dict(doc[name])
    parents = job.get("extends")
    if not parents:
        return job
    if isinstance(parents, str):
        parents = [parents]
    merged = {}
    for parent in parents:
        merged.update(resolve_job(doc, parent, seen))
    merged.update(job)
    return merged


def job_included(job, env):
    rules = job.get("rules")
    if not rules:
        return True
    for rule in rules:
        condition = rule.get("if")
        if condition is not None and not eval_if(condition, env):
            continue
        return rule.get("when", "on_success") != "never"
    return False


def eval_if(expression, env):
    tokens = tokenize_if(expression)
    value, index = parse_or(tokens, 0, env)
    if index != len(tokens):
        raise ValueError(f"trailing tokens in {expression!r}")
    return value


def tokenize_if(expression):
    tokens = []
    pos = 0
    while pos < len(expression):
        match = _IF_TOKEN.match(expression, pos)
        if not match:
            raise ValueError(f"cannot tokenize {expression!r} at {pos}")
        pos = match.end()
        if match.group("var"):
            tokens.append(("var", match.group("var")[1:]))
        elif match.group("str"):
            tokens.append(("str", match.group("str")[1:-1]))
        elif match.group("regex"):
            tokens.append(("regex", match.group("regex")[1:-1]))
        else:
            tokens.append(("op", match.group("op")))
    return tokens


def parse_or(tokens, index, env):
    value, index = parse_and(tokens, index, env)
    while index < len(tokens) and tokens[index] == ("op", "||"):
        right, index = parse_and(tokens, index + 1, env)
        value = value or right
    return value, index


def parse_and(tokens, index, env):
    value, index = parse_unary(tokens, index, env)
    while index < len(tokens) and tokens[index] == ("op", "&&"):
        right, index = parse_unary(tokens, index + 1, env)
        value = value and right
    return value, index


def parse_unary(tokens, index, env):
    if index < len(tokens) and tokens[index] == ("op", "!"):
        value, index = parse_unary(tokens, index + 1, env)
        return (not value), index
    if index < len(tokens) and tokens[index] == ("op", "("):
        value, index = parse_or(tokens, index + 1, env)
        if index >= len(tokens) or tokens[index] != ("op", ")"):
            raise ValueError("missing closing parenthesis")
        return value, index + 1
    return parse_compare(tokens, index, env)


def parse_compare(tokens, index, env):
    left, index = parse_value(tokens, index, env)
    if index < len(tokens) and tokens[index][0] == "op" and tokens[index][1] in ("==", "!=", "=~"):
        op = tokens[index][1]
        right, index = parse_value(tokens, index + 1, env)
        if op == "==":
            return left == right, index
        if op == "!=":
            return left != right, index
        return re.search(right, left) is not None, index
    return bool(left), index


def parse_value(tokens, index, env):
    if index >= len(tokens):
        raise ValueError("expected a value")
    kind, value = tokens[index]
    if kind == "var":
        return env.get(value, ""), index + 1
    if kind in ("str", "regex"):
        return value, index + 1
    raise ValueError(f"expected a value, got {tokens[index]!r}")


if __name__ == "__main__":
    unittest.main()
