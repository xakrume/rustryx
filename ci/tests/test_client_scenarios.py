"""The client CI job must fail when a required tool is missing."""

import importlib.util
import pathlib
import tempfile
import unittest

CI = pathlib.Path(__file__).resolve().parent.parent


def load():
    spec = importlib.util.spec_from_file_location(
        "client_scenarios", CI / "client-scenarios.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MissingToolTests(unittest.TestCase):
    def test_missing_tool_is_an_error(self):
        module = load()
        with self.assertRaises(module.MissingTool) as raised:
            module.require_tools(["mvn", "definitely-not-a-client-tool"])
        self.assertIn("definitely-not-a-client-tool", str(raised.exception))

    def test_missing_skopeo_policy_is_written_for_the_job(self):
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            user = root / "policy.json"
            module.ensure_skopeo_policy(system=root / "missing.json", user=user)
            self.assertIn("insecureAcceptAnything", user.read_text(encoding="utf-8"))

    def test_existing_skopeo_policy_is_left_alone(self):
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            system = root / "system.json"
            system.write_text("{}\n", encoding="utf-8")
            user = root / "user.json"
            module.ensure_skopeo_policy(system=system, user=user)
            self.assertFalse(user.exists())

    def test_lock_pins_every_client(self):
        text = (CI / "tools.lock").read_text(encoding="utf-8")
        for tool in (
            "maven",
            "jre",
            "helm",
            "node",
            "python",
            "dart",
            "go",
            "distribution-spec",
        ):
            self.assertRegex(text, rf"(?m)^{tool} ")
        self.assertNotIn("lework/skopeo-binary", text)
