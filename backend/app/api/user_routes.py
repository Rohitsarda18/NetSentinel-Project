"""Admin-only User & Role Management API endpoints (/api/users/*)."""

import re

from flask import Blueprint, g, jsonify, request

from ..models import User, db
from ..security.audit import record_audit
from ..security.auth import VALID_ROLES, role_required

users_bp = Blueprint("users", __name__, url_prefix="/api/users")

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.\-]{3,64}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@users_bp.route("", methods=["GET"])
@role_required("admin")
def list_users():
    """List all SOC user accounts and roles (Admin only)."""
    users = User.query.order_by(User.id.asc()).all()
    return jsonify({"users": [u.to_dict() for u in users]})


@users_bp.route("", methods=["POST"])
@role_required("admin")
def create_user():
    """Create a new SOC user with validated role (Admin only)."""
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    full_name = (data.get("full_name") or "").strip() or username
    role = (data.get("role") or "analyst").strip().lower()
    password = data.get("password") or ""

    if not USERNAME_RE.match(username):
        return jsonify({"error": "Username must be 3-64 chars (letters, numbers, _, ., -)."}), 400
    if not EMAIL_RE.match(email):
        return jsonify({"error": "Valid email address is required."}), 400
    if role not in VALID_ROLES:
        return jsonify({"error": f"Invalid role. Allowed roles: {sorted(VALID_ROLES)}"}), 400

    if User.query.filter_by(username=username).first():
        return jsonify({"error": f"Username '{username}' already exists."}), 409
    if User.query.filter_by(email=email).first():
        return jsonify({"error": f"Email '{email}' is already registered."}), 409

    user = User(
        username=username,
        email=email,
        full_name=full_name[:120],
        role=role,
        is_active=True,
    )
    try:
        user.set_password(password)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    db.session.add(user)
    db.session.commit()

    record_audit(
        action="USER_CREATED",
        resource_type="user",
        resource_id=str(user.id),
        status_code=201,
        details=f"Created user '{user.username}' with role '{user.role}'",
    )
    return jsonify({"user": user.to_dict()}), 201


@users_bp.route("/<int:user_id>", methods=["PATCH"])
@role_required("admin")
def update_user(user_id: int):
    """Update a user's role, active state, profile, or password (Admin only)."""
    target_user = db.session.get(User, user_id)
    if not target_user:
        return jsonify({"error": "User not found."}), 404

    data = request.get_json(silent=True) or {}

    if "role" in data:
        new_role = (data.get("role") or "").strip().lower()
        if new_role not in VALID_ROLES:
            return jsonify({"error": f"Invalid role. Allowed roles: {sorted(VALID_ROLES)}"}), 400
        if target_user.id == g.current_user.id and new_role != "admin":
            return jsonify({"error": "Administrators cannot demote their own active account."}), 400
        target_user.role = new_role

    if "is_active" in data:
        new_active = bool(data["is_active"])
        if target_user.id == g.current_user.id and not new_active:
            return jsonify({"error": "Administrators cannot deactivate their own active account."}), 400
        target_user.is_active = new_active

    if "full_name" in data:
        fn = (data.get("full_name") or "").strip()
        if fn:
            target_user.full_name = fn[:120]

    if "email" in data:
        email = (data.get("email") or "").strip().lower()
        if not EMAIL_RE.match(email):
            return jsonify({"error": "Invalid email address."}), 400
        existing = User.query.filter(User.email == email, User.id != target_user.id).first()
        if existing:
            return jsonify({"error": "Email already in use by another account."}), 409
        target_user.email = email

    if data.get("password"):
        try:
            target_user.set_password(data["password"])
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    db.session.commit()
    record_audit(
        action="USER_UPDATED",
        resource_type="user",
        resource_id=str(target_user.id),
        status_code=200,
        details=f"Updated user '{target_user.username}' (role={target_user.role}, active={target_user.is_active})",
    )
    return jsonify({"user": target_user.to_dict()})


@users_bp.route("/<int:user_id>", methods=["DELETE"])
@role_required("admin")
def delete_user(user_id: int):
    """Delete a user account (Admin only, cannot delete own active account)."""
    target_user = db.session.get(User, user_id)
    if not target_user:
        return jsonify({"error": "User not found."}), 404
    if target_user.id == g.current_user.id:
        return jsonify({"error": "Administrators cannot delete their own active account."}), 400

    username = target_user.username
    db.session.delete(target_user)
    db.session.commit()

    record_audit(
        action="USER_DELETED",
        resource_type="user",
        resource_id=str(user_id),
        status_code=200,
        details=f"Deleted user '{username}'",
    )
    return jsonify({"message": f"User '{username}' deleted."})
