"""Authentication, Session Management, and Password Recovery API endpoints (/api/auth/*)."""

from datetime import timedelta
import hashlib
import re
import secrets

from flask import Blueprint, current_app, g, jsonify, make_response, request
from sqlalchemy import func

from ..models import PasswordResetToken, User, db, utcnow
from ..security.audit import record_audit
from ..security.auth import (
    REVOKED_TOKENS,
    create_access_token,
    extract_token_from_request,
    generate_csrf_token,
    get_role_permissions,
    limiter,
    login_required,
)
from ..services.email_service import is_smtp_configured, send_password_reset_email

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _hash_reset_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _validate_password_policy(password: str) -> tuple[bool, str]:
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter."
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter."
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one number."
    if not any(not c.isalnum() for c in password):
        return False, "Password must contain at least one special character."
    return True, ""


@auth_bp.route("/login", methods=["POST"])
@limiter.limit("15 per minute")
def login():
    """Authenticate by username or registered email with lockout & secure cookies."""
    data = request.get_json(silent=True) or {}
    identifier = (data.get("username") or data.get("email") or "").strip()
    password = data.get("password") or ""
    remember_me = bool(data.get("remember_me", False))

    if not identifier or not password:
        return jsonify({"error": "Username/email and password are required."}), 400

    user = User.query.filter(
        (User.username == identifier) | (func.lower(User.email) == identifier.lower())
    ).first()

    now = utcnow()
    max_attempts = int(current_app.config.get("MAX_FAILED_LOGINS", 5))
    lockout_minutes = int(current_app.config.get("ACCOUNT_LOCKOUT_MINUTES", 15))

    if user and user.locked_until and user.locked_until > now:
        record_audit(
            action="LOGIN_BLOCKED_LOCKED",
            resource_type="auth",
            resource_id=str(user.id),
            status_code=429,
            details="Login attempted while account temporarily locked.",
            username_override=user.username,
            user_id_override=user.id,
        )
        return (
            jsonify(
                {
                    "error": "Account is temporarily locked due to repeated failed login attempts. Try again later or reset your password."
                }
            ),
            429,
        )

    if not user or not user.is_active or not user.check_password(password):
        if user:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= max_attempts:
                user.locked_until = now + timedelta(minutes=lockout_minutes)
                record_audit(
                    action="ACCOUNT_LOCKED",
                    resource_type="auth",
                    resource_id=str(user.id),
                    status_code=429,
                    details=f"Account locked for {lockout_minutes}m after {max_attempts} failed attempts.",
                    username_override=user.username,
                    user_id_override=user.id,
                )
            db.session.commit()

        record_audit(
            action="LOGIN_FAILED",
            resource_type="auth",
            resource_id=identifier[:64],
            status_code=401,
            details="Invalid credentials or inactive account.",
            username_override=user.username if user else "anonymous",
            user_id_override=user.id if user else None,
        )
        return jsonify({"error": "Invalid username/email or password."}), 401

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    db.session.commit()

    token = create_access_token(user, remember_me=remember_me)
    csrf_token = generate_csrf_token()
    cookie_max_age = (
        int(current_app.config.get("JWT_REMEMBER_DAYS", 7)) * 24 * 3600
        if remember_me
        else int(current_app.config.get("JWT_EXPIRY_HOURS", 12)) * 3600
    )

    record_audit(
        action="LOGIN_SUCCESS",
        resource_type="auth",
        resource_id=str(user.id),
        status_code=200,
        details=f"Authenticated role={user.role}, remember_me={remember_me}",
        username_override=user.username,
        user_id_override=user.id,
    )

    resp = make_response(
        jsonify(
            {
                "access_token": token,
                "token_type": "Bearer",
                "remember_me": remember_me,
                "user": {
                    **user.to_dict(),
                    "permissions": get_role_permissions(user.role),
                },
            }
        )
    )
    resp.set_cookie(
        "ns_access_token",
        token,
        httponly=True,
        samesite="Lax",
        secure=bool(request.is_secure),
        max_age=cookie_max_age,
    )
    resp.set_cookie(
        "ns_csrf_token",
        csrf_token,
        httponly=False,
        samesite="Lax",
        secure=bool(request.is_secure),
        max_age=cookie_max_age,
    )
    return resp


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    token = extract_token_from_request()
    if token:
        REVOKED_TOKENS.add(token)
    record_audit(
        action="LOGOUT",
        resource_type="auth",
        resource_id=str(g.current_user.id),
        status_code=200,
        details="User logged out and token revoked.",
    )
    resp = make_response(jsonify({"message": "Logged out successfully."}))
    resp.delete_cookie("ns_access_token")
    resp.delete_cookie("ns_csrf_token")
    return resp


@auth_bp.route("/me", methods=["GET"])
@login_required
def me():
    return jsonify(
        {
            "user": {
                **g.current_user.to_dict(),
                "permissions": get_role_permissions(g.current_user.role),
            }
        }
    )


@auth_bp.route("/recovery-status", methods=["GET"])
def recovery_status():
    """Return non-sensitive password recovery availability (no secrets exposed)."""
    return jsonify(
        {
            "smtp_configured": is_smtp_configured(current_app.config),
            "expiry_minutes": int(current_app.config.get("PASSWORD_RESET_EXPIRY_MINUTES", 15)),
        }
    )


@auth_bp.route("/forgot-password", methods=["POST"])
@limiter.limit("5 per minute")
def forgot_password():
    """Initiate single-use password reset via configured SMTP without email enumeration."""
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()

    if not EMAIL_RE.match(email):
        return jsonify({"error": "Please provide a valid email address."}), 400

    if not is_smtp_configured(current_app.config):
        record_audit(
            action="PASSWORD_RESET_UNAVAILABLE",
            resource_type="auth",
            resource_id="smtp",
            status_code=503,
            details="Password recovery requested while SMTP is not configured.",
            username_override="anonymous",
        )
        return (
            jsonify(
                {
                    "error": "Password recovery email delivery is not configured on this server. Configure SMTP environment variables or contact your SOC Administrator.",
                    "smtp_configured": False,
                }
            ),
            503,
        )

    user = User.query.filter(func.lower(User.email) == email).first()
    expiry_minutes = int(current_app.config.get("PASSWORD_RESET_EXPIRY_MINUTES", 15))

    if user and user.is_active:
        # Invalidate any previously issued unused reset tokens for this user
        PasswordResetToken.query.filter_by(user_id=user.id, is_used=False).update(
            {"is_used": True, "used_at": utcnow()}
        )

        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_reset_token(raw_token)
        reset_row = PasswordResetToken(
            user_id=user.id,
            token_hash=token_hash,
            expires_at=utcnow() + timedelta(minutes=expiry_minutes),
            is_used=False,
            requested_ip=request.remote_addr,
        )
        db.session.add(reset_row)
        db.session.commit()

        frontend_url = str(current_app.config.get("FRONTEND_URL") or "http://localhost:5173").rstrip("/")
        reset_url = f"{frontend_url}/reset-password?token={raw_token}"

        sent, _msg = send_password_reset_email(
            config=current_app.config,
            recipient_email=user.email,
            recipient_name=user.full_name or user.username,
            reset_url=reset_url,
            expiry_minutes=expiry_minutes,
        )
        if not sent:
            # Invalidate the token if email failed to send
            reset_row.is_used = True
            reset_row.used_at = utcnow()
            db.session.commit()
            record_audit(
                action="PASSWORD_RESET_EMAIL_FAILED",
                resource_type="auth",
                resource_id=str(user.id),
                status_code=503,
                details="SMTP transport error during password reset dispatch.",
                username_override=user.username,
                user_id_override=user.id,
            )
            return (
                jsonify(
                    {
                        "error": "Unable to dispatch password recovery email right now. Contact your SOC Administrator."
                    }
                ),
                503,
            )

        record_audit(
            action="PASSWORD_RESET_REQUESTED",
            resource_type="auth",
            resource_id=str(user.id),
            status_code=200,
            details=f"Password reset email dispatched (expires in {expiry_minutes}m).",
            username_override=user.username,
            user_id_override=user.id,
        )
    else:
        # Generic audit without leaking whether email exists
        record_audit(
            action="PASSWORD_RESET_REQUESTED",
            resource_type="auth",
            resource_id="unmatched",
            status_code=200,
            details="Password reset submitted for non-existent or inactive email.",
            username_override="anonymous",
        )

    return jsonify(
        {
            "message": "If an account matching that email is registered, password recovery instructions have been sent.",
            "expiry_minutes": expiry_minutes,
        }
    )


@auth_bp.route("/reset-password", methods=["POST"])
@limiter.limit("10 per minute")
def reset_password():
    """Verify single-use hashed token, enforce password policy, update hash, invalidate sessions."""
    data = request.get_json(silent=True) or {}
    raw_token = (data.get("token") or "").strip()
    new_password = data.get("new_password") or ""
    confirm_password = data.get("confirm_password") or ""

    if not raw_token:
        return jsonify({"error": "Password reset token is required."}), 400
    if new_password != confirm_password:
        return jsonify({"error": "New password and confirmation do not match."}), 400

    ok_pw, pw_err = _validate_password_policy(new_password)
    if not ok_pw:
        return jsonify({"error": pw_err}), 400

    token_hash = _hash_reset_token(raw_token)
    reset_row = PasswordResetToken.query.filter_by(token_hash=token_hash).first()
    now = utcnow()

    if not reset_row or reset_row.is_used or reset_row.used_at is not None or reset_row.expires_at < now:
        record_audit(
            action="PASSWORD_RESET_FAILED",
            resource_type="auth",
            resource_id="reset_token",
            status_code=400,
            details="Invalid, expired, or already-used password reset token.",
            username_override="anonymous",
        )
        return jsonify({"error": "Invalid or expired password reset token."}), 400

    user = db.session.get(User, reset_row.user_id)
    if not user or not user.is_active:
        return jsonify({"error": "Invalid or expired password reset token."}), 400

    # Mark token single-use, update password hash, unlock account, and invalidate all active JWTs
    reset_row.is_used = True
    reset_row.used_at = now
    user.set_password(new_password)
    user.token_version = int(getattr(user, "token_version", 1) or 1) + 1
    user.failed_login_attempts = 0
    user.locked_until = None
    db.session.commit()

    record_audit(
        action="PASSWORD_RESET_COMPLETED",
        resource_type="auth",
        resource_id=str(user.id),
        status_code=200,
        details="Password updated via recovery token; existing sessions invalidated.",
        username_override=user.username,
        user_id_override=user.id,
    )
    return jsonify(
        {
            "message": "Your password has been updated and all prior sessions have been invalidated. Please sign in with your new password."
        }
    )
