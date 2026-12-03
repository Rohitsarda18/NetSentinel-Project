"""Comprehensive tests for authentication, lockout, rate limiting, and password recovery."""

from datetime import timedelta
import hashlib
import re
import smtplib

from app import create_app
from app.config.settings import TestConfig
from app.models import AuditLog, PasswordResetToken, User, db, utcnow


class _FakeSMTP:
    """In-memory SMTP stub capturing dispatched MIME messages without network calls."""

    sent_messages = []

    def __init__(self, host, port, timeout=10):
        self.host = host
        self.port = port
        self.logged_in = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def ehlo(self):
        return (250, b"OK")

    def starttls(self):
        return (220, b"Ready")

    def login(self, username, password):
        self.logged_in = (username, password)

    def send_message(self, msg):
        _FakeSMTP.sent_messages.append(msg)


def _extract_token_from_email(msg) -> str:
    html_part = msg.get_body(preferencelist=("html",))
    content = html_part.get_content() if html_part else msg.get_content()
    match = re.search(r"token=([A-Za-z0-9_\-]+)", content)
    assert match, "Reset URL token not found in email body"
    return match.group(1)


def test_login_by_username_or_email_and_remember_me(client):
    # Admin login with email + remember_me
    r_admin = client.post(
        "/api/auth/login",
        json={"username": "admin@netsentinel.local", "password": TestConfig.ADMIN_PASSWORD, "remember_me": True},
    )
    assert r_admin.status_code == 200
    assert r_admin.get_json()["user"]["role"] == "admin"
    assert r_admin.get_json()["remember_me"] is True

    # Analyst login with username
    r_analyst = client.post(
        "/api/auth/login",
        json={"username": TestConfig.ANALYST_USERNAME, "password": TestConfig.ANALYST_PASSWORD},
    )
    assert r_analyst.status_code == 200
    assert r_analyst.get_json()["user"]["role"] == "analyst"

    # Invalid credentials return generic 401
    r_bad = client.post(
        "/api/auth/login",
        json={"username": "analyst", "password": "WrongPassword123!"},
    )
    assert r_bad.status_code == 401
    assert "Invalid username/email or password" in r_bad.get_json()["error"]


def test_account_lockout_after_repeated_failures(client, app):
    for _ in range(app.config["MAX_FAILED_LOGINS"]):
        resp = client.post(
            "/api/auth/login",
            json={"username": TestConfig.ANALYST_USERNAME, "password": "BadPassword!1"},
        )
    assert resp.status_code == 401

    # Next attempt (even with valid password) is blocked while locked
    locked_resp = client.post(
        "/api/auth/login",
        json={"username": TestConfig.ANALYST_USERNAME, "password": TestConfig.ANALYST_PASSWORD},
    )
    assert locked_resp.status_code == 429
    assert "locked" in locked_resp.get_json()["error"].lower()


def test_forgot_password_requires_smtp_and_never_fakes_delivery(client, app):
    # Unconfigured SMTP_HOST returns 503 and does NOT fake success
    app.config["SMTP_HOST"] = ""
    st = client.get("/api/auth/recovery-status")
    assert st.status_code == 200
    assert st.get_json()["smtp_configured"] is False

    resp = client.post("/api/auth/forgot-password", json={"email": "analyst@netsentinel.local"})
    assert resp.status_code == 503
    assert resp.get_json()["smtp_configured"] is False


def test_full_password_reset_lifecycle_and_session_invalidation(client, app, monkeypatch):
    _FakeSMTP.sent_messages.clear()
    app.config["SMTP_HOST"] = "smtp.lab.local"
    app.config["SMTP_PORT"] = 587
    app.config["SMTP_USERNAME"] = "mailer@netsentinel.local"
    app.config["SMTP_PASSWORD"] = "smtp-secret-placeholder"
    app.config["SMTP_FROM_EMAIL"] = "noreply@netsentinel.local"
    monkeypatch.setattr(smtplib, "SMTP", _FakeSMTP)

    # 1. Existing session before reset
    login_before = client.post(
        "/api/auth/login",
        json={"username": "analyst", "password": TestConfig.ANALYST_PASSWORD},
    )
    assert login_before.status_code == 200
    old_token = login_before.get_json()["access_token"]
    old_headers = {"Authorization": f"Bearer {old_token}"}
    assert client.get("/api/auth/me", headers=old_headers).status_code == 200

    # 2. Unknown email returns identical generic 200 without sending email
    unknown_resp = client.post(
        "/api/auth/forgot-password",
        json={"email": "nonexistent@netsentinel.local"},
    )
    assert unknown_resp.status_code == 200
    assert len(_FakeSMTP.sent_messages) == 0

    # 3. Known analyst email dispatches branded HTML email & stores ONLY hashed token
    known_resp = client.post(
        "/api/auth/forgot-password",
        json={"email": "analyst@netsentinel.local"},
    )
    assert known_resp.status_code == 200
    assert known_resp.get_json()["message"] == unknown_resp.get_json()["message"]
    assert len(_FakeSMTP.sent_messages) == 1

    email_msg = _FakeSMTP.sent_messages[0]
    html_content = email_msg.get_body(preferencelist=("html",)).get_content()
    assert "NetSentinel" in html_content
    assert "Security Warning" in html_content
    assert "15 minutes" in html_content

    raw_token = _extract_token_from_email(email_msg)
    expected_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    with app.app_context():
        row = PasswordResetToken.query.filter_by(token_hash=expected_hash).first()
        assert row is not None
        assert row.token_hash != raw_token
        assert row.is_used is False

    # 4. Password mismatch & weak password rejected
    mismatch = client.post(
        "/api/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "NewStrongPass@2026!",
            "confirm_password": "DifferentPass@2026!",
        },
    )
    assert mismatch.status_code == 400

    weak = client.post(
        "/api/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "weak",
            "confirm_password": "weak",
        },
    )
    assert weak.status_code == 400

    # 5. Valid reset succeeds
    ok_reset = client.post(
        "/api/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "NewAnalystPass@2026!",
            "confirm_password": "NewAnalystPass@2026!",
        },
    )
    assert ok_reset.status_code == 200

    # 6. Prior session JWT is invalidated immediately after password reset
    assert client.get("/api/auth/me", headers=old_headers).status_code == 401

    # 7. Reused reset token is rejected
    reused = client.post(
        "/api/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "AnotherPass@2026!",
            "confirm_password": "AnotherPass@2026!",
        },
    )
    assert reused.status_code == 400

    # 8. Old password fails, new password succeeds, and RBAC role remains 'analyst'
    assert (
        client.post(
            "/api/auth/login",
            json={"username": "analyst", "password": TestConfig.ANALYST_PASSWORD},
        ).status_code
        == 401
    )
    new_login = client.post(
        "/api/auth/login",
        json={"username": "analyst", "password": "NewAnalystPass@2026!"},
    )
    assert new_login.status_code == 200
    assert new_login.get_json()["user"]["role"] == "analyst"

    # RBAC still blocks analyst from admin settings
    new_headers = {"Authorization": f"Bearer {new_login.get_json()['access_token']}"}
    assert client.get("/api/settings", headers=new_headers).status_code == 403

    # Verify audit trail never stored raw token or new password
    with app.app_context():
        logs = AuditLog.query.all()
        assert any(l.action == "PASSWORD_RESET_COMPLETED" for l in logs)
        for l in logs:
            assert raw_token not in (l.details or "")
            assert "NewAnalystPass@2026!" not in (l.details or "")


def test_expired_reset_token_is_rejected(client, app, monkeypatch):
    _FakeSMTP.sent_messages.clear()
    app.config["SMTP_HOST"] = "smtp.lab.local"
    app.config["SMTP_FROM_EMAIL"] = "noreply@netsentinel.local"
    monkeypatch.setattr(smtplib, "SMTP", _FakeSMTP)

    assert (
        client.post(
            "/api/auth/forgot-password",
            json={"email": "admin@netsentinel.local"},
        ).status_code
        == 200
    )
    raw_token = _extract_token_from_email(_FakeSMTP.sent_messages[0])
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    # Force expiry into the past
    with app.app_context():
        row = PasswordResetToken.query.filter_by(token_hash=token_hash).first()
        row.expires_at = utcnow() - timedelta(minutes=1)
        db.session.commit()

    expired_resp = client.post(
        "/api/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "NewAdminPass@2026!",
            "confirm_password": "NewAdminPass@2026!",
        },
    )
    assert expired_resp.status_code == 400
    assert "expired" in expired_resp.get_json()["error"].lower()


def test_forgot_password_rate_limiting(tmp_path, monkeypatch):
    class RateLimitedConfig(TestConfig):
        RATELIMIT_ENABLED = True
        SMTP_HOST = "smtp.lab.local"
        SMTP_FROM_EMAIL = "noreply@netsentinel.local"
        ML_MODEL_PATH = str(tmp_path / "rl_iforest.joblib")
        REPORTS_PATH = str(tmp_path / "reports")
        LOG_FILE = str(tmp_path / "rl.log")

    monkeypatch.setattr(smtplib, "SMTP", _FakeSMTP)
    rl_app = create_app(RateLimitedConfig, start_worker=False)
    rl_client = rl_app.test_client()

    statuses = []
    for _ in range(7):
        r = rl_client.post("/api/auth/forgot-password", json={"email": "unknown@netsentinel.local"})
        statuses.append(r.status_code)

    assert 429 in statuses
