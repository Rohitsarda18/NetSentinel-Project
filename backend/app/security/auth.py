"""Authentication, RBAC, rate limiting, and security headers for NetSentinel."""

from datetime import datetime, timedelta, timezone
from functools import wraps
import logging
import secrets
from typing import Callable

from flask import current_app, g, jsonify, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import jwt

from ..models import AuditLog, User, db

logger = logging.getLogger("netsentinel.security")

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["300 per minute"],
    storage_uri="memory://",
)

# Simple in-memory token revocation list for clean logout within token lifetime
REVOKED_TOKENS: set[str] = set()

VALID_ROLES = {"admin", "analyst", "viewer"}

ROLE_PERMISSIONS = {
    "admin": {
        "manage_users": True,
        "manage_settings": True,
        "configure_api_security": True,
        "control_capture": True,
        "retrain_ml": True,
        "investigate_incidents": True,
        "run_assessments": True,
        "generate_reports": True,
        "view_monitoring": True,
    },
    "analyst": {
        "manage_users": False,
        "manage_settings": False,
        "configure_api_security": False,
        "control_capture": False,
        "retrain_ml": False,
        "investigate_incidents": True,
        "run_assessments": True,
        "generate_reports": True,
        "view_monitoring": True,
    },
    "viewer": {
        "manage_users": False,
        "manage_settings": False,
        "configure_api_security": False,
        "control_capture": False,
        "retrain_ml": False,
        "investigate_incidents": False,
        "run_assessments": False,
        "generate_reports": False,
        "view_monitoring": True,
    },
}


def get_role_permissions(role: str) -> dict[str, bool]:
    """Return canonical server-side permission map for a user role."""
    return dict(ROLE_PERMISSIONS.get(role, ROLE_PERMISSIONS["viewer"]))


def create_access_token(user: User, remember_me: bool = False) -> str:
    """Issue a signed JWT containing user identity and token_version (role verified from DB)."""
    now = datetime.now(timezone.utc)
    if remember_me:
        exp = now + timedelta(days=current_app.config.get("JWT_REMEMBER_DAYS", 7))
    else:
        exp = now + timedelta(hours=current_app.config.get("JWT_EXPIRY_HOURS", 12))
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "tv": int(getattr(user, "token_version", 1) or 1),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def generate_csrf_token() -> str:
    """Generate a random double-submit CSRF token for cookie-authenticated sessions."""
    return secrets.token_urlsafe(24)


def decode_access_token(token: str) -> dict | None:
    """Decode and validate a JWT access token."""
    if not token or token in REVOKED_TOKENS:
        return None
    try:
        payload = jwt.decode(
            token,
            current_app.config["JWT_SECRET_KEY"],
            algorithms=["HS256"],
        )
        return payload
    except jwt.PyJWTError:
        return None


def extract_token_from_request() -> str | None:
    """Extract JWT from Authorization Bearer header or HttpOnly cookie."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    cookie_token = request.cookies.get("ns_access_token")
    if cookie_token:
        return cookie_token.strip()
    return None


def login_required(fn: Callable) -> Callable:
    """Protect endpoints with valid JWT, token_version match, CSRF check, and active DB user."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        using_cookie_only = not auth_header.startswith("Bearer ") and bool(
            request.cookies.get("ns_access_token")
        )
        if using_cookie_only and request.method in ("POST", "PUT", "PATCH", "DELETE"):
            csrf_cookie = request.cookies.get("ns_csrf_token") or ""
            csrf_header = request.headers.get("X-CSRF-Token") or ""
            if not csrf_cookie or not secrets.compare_digest(csrf_cookie, csrf_header):
                return jsonify({"error": "CSRF validation failed."}), 403

        token = extract_token_from_request()
        payload = decode_access_token(token) if token else None
        if not payload:
            return jsonify({"error": "Authentication required."}), 401

        try:
            user_id = int(payload["sub"])
        except (KeyError, TypeError, ValueError):
            return jsonify({"error": "Invalid authentication token."}), 401

        # Always load the authoritative user, role, and token_version from the database
        user = db.session.get(User, user_id)
        if not user or not user.is_active:
            return jsonify({"error": "User account is inactive or not found."}), 401

        token_ver = int(payload.get("tv", 1))
        if token_ver != int(getattr(user, "token_version", 1) or 1):
            return jsonify({"error": "Session has been invalidated. Please sign in again."}), 401

        g.current_user = user
        g.current_token = token
        return fn(*args, **kwargs)

    return wrapper


def log_access_denied(user: User, required_roles: tuple[str, ...]) -> None:
    """Record an ACCESS_DENIED audit entry when RBAC blocks an unauthorized action."""
    audit = AuditLog(
        user_id=user.id,
        username=user.username,
        action="ACCESS_DENIED",
        resource_type="endpoint",
        resource_id=request.path,
        method=request.method,
        endpoint=request.path,
        ip_address=request.remote_addr,
        status_code=403,
        details=f"Role '{user.role}' denied; required one of {required_roles}",
    )
    db.session.add(audit)
    db.session.commit()


def role_required(*allowed_roles: str) -> Callable:
    """Enforce server-side role-based access control using DB user.role."""

    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            user: User = g.current_user
            if user.role not in allowed_roles:
                log_access_denied(user, allowed_roles)
                return (
                    jsonify(
                        {
                            "error": "Forbidden: insufficient role privileges for this operation.",
                            "required_roles": list(allowed_roles),
                            "current_role": user.role,
                        }
                    ),
                    403,
                )
            return fn(*args, **kwargs)

        wrapper._allowed_roles = allowed_roles
        return wrapper

    return decorator


# Backwards-compatible aliases used across existing modules
require_auth = login_required
require_role = role_required


def apply_security_headers(response):
    """Attach hardened HTTP security headers to every response."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self' ws: wss: http://127.0.0.1:5050 http://localhost:5050;",
    )
    if request.path.startswith("/api/auth"):
        response.headers["Cache-Control"] = "no-store"
    return response
