"""Tests for ci/keycloak_checks.py. Run: python3 -I -m unittest discover -s ci/tests"""

import base64
import contextlib
import importlib.util
import io
import json
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "keycloak_checks.py"
SPEC = importlib.util.spec_from_file_location("keycloak_checks", SCRIPT)
keycloak_checks = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(keycloak_checks)

BASE = "https://keycloak.test"
ISSUED_AT = 1_800_000_000


def unsigned(claims: dict) -> str:
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"x.{payload}.x"


class FakeKeycloak(keycloak_checks.Checker):
    """Issues the tokens the realm should issue, with a chosen lifetime. No network."""

    def __init__(self, lifetime: int) -> None:
        self.base = BASE
        self.failures = []
        self.lifetime = lifetime

    def user_token(self, username: str, password: str) -> dict:
        return {"access_token": unsigned({
            "groups": keycloak_checks.USERS[username],
            "aud": "rustryx-ui",
            "azp": "rustryx-ui",
            "iss": f"{BASE}/realms/{keycloak_checks.REALM}",
            "iat": ISSUED_AT,
            "exp": ISSUED_AT + self.lifetime,
        })}


def failures(lifetime: int) -> list:
    checker = FakeKeycloak(lifetime)
    with contextlib.redirect_stdout(io.StringIO()):
        checker.check_users()
    return checker.failures


class TokenLifetime(unittest.TestCase):
    def test_the_configured_lifetime_passes(self):
        self.assertEqual(failures(300), [])

    def test_one_second_more_passes(self):
        self.assertEqual(failures(301), [])

    def test_any_other_lifetime_fails(self):
        for lifetime in (0, 299, 302, 600):
            with self.subTest(lifetime=lifetime):
                self.assertEqual(failures(lifetime), ["alice: access token lives 300 s"])


if __name__ == "__main__":
    unittest.main()
