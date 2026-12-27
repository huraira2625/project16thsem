import os
import unittest
from unittest.mock import patch

from app import create_app
from app.auth.routes import _safe_next_url
from app.auth.services import generate_reset_token, send_verification_email, verify_reset_token
from app.config import _normalize_db_url, _required_secret
from app.extensions import db
from flask import url_for
from app.models import User


class TestConfigAndAuthSecurity(unittest.TestCase):
    def setUp(self):
        class TestConfig:
            TESTING = True
            SECRET_KEY = "test-secret-key"
            SECURITY_PASSWORD_SALT = "test-password-salt"
            PUBLIC_APP_URL = "https://trusted.example"
            SQLALCHEMY_DATABASE_URI = "sqlite://"
            SQLALCHEMY_TRACK_MODIFICATIONS = False
            WTF_CSRF_ENABLED = False

        self.app = create_app(TestConfig)
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def test_reset_token_is_invalidated_after_password_reset(self):
        user = User(username="tester", email="tester@example.com")
        user.set_password("initial-password")
        db.session.add(user)
        db.session.commit()

        token = generate_reset_token(user)
        self.assertIsNotNone(verify_reset_token(token))

        user.password_reset_version += 1
        db.session.commit()
        self.assertIsNone(verify_reset_token(token))

    def test_protocol_relative_redirect_is_rejected(self):
        with self.app.test_request_context("/"):
            self.assertEqual(_safe_next_url("//attacker.example"), url_for("main.dashboard"))
            self.assertEqual(_safe_next_url("https://attacker.example"), url_for("main.dashboard"))
            self.assertEqual(_safe_next_url("/\\\\attacker.example"), url_for("main.dashboard"))

    def test_email_links_ignore_untrusted_request_host(self):
        user = User(username="tester", email="tester@example.com")
        with self.app.test_request_context("/", headers={"Host": "attacker.example"}):
            with patch("app.auth.services._send_email", return_value=True) as send_email:
                self.assertTrue(send_verification_email(user))
                html = send_email.call_args.args[2]
                self.assertIn("https://trusted.example/", html)
                self.assertNotIn("attacker.example", html)

    def test_local_relative_redirect_is_allowed(self):
        with self.app.test_request_context("/"):
            self.assertEqual(_safe_next_url("/dashboard?tab=profile"), "/dashboard?tab=profile")

    def test_vercel_requires_persistent_database(self):
        with patch.dict(os.environ, {"VERCEL": "1"}, clear=False):
            with self.assertRaisesRegex(RuntimeError, "DATABASE_URL"):
                _normalize_db_url(None)

    def test_vercel_requires_secrets(self):
        with patch.dict(os.environ, {"VERCEL": "1"}, clear=False):
            with patch.dict(os.environ, {}, clear=True):
                with patch.dict(os.environ, {"VERCEL": "1"}, clear=False):
                    with self.assertRaisesRegex(RuntimeError, "SECRET_KEY"):
                        _required_secret("SECRET_KEY", "unsafe-default")


if __name__ == "__main__":
    unittest.main()
