"""Audit logging helper for administrative and security-relevant events."""

from flask import g, request
from ..models import AuditLog, db


def record_audit(
    action: str,
    resource_type: str | None = None,
    resource_id: str | None = None,
    status_code: int = 200,
    details: str | None = None,
    username_override: str | None = None,
    user_id_override: int | None = None,
) -> None:
    """Persist an audit log record without storing sensitive credentials."""
    user = getattr(g, "current_user", None)
    username = username_override or (user.username if user else "system")
    user_id = user_id_override if user_id_override is not None else (user.id if user else None)

    method = None
    endpoint = None
    ip_address = None
    try:
        method = request.method
        endpoint = request.path
        ip_address = request.remote_addr
    except RuntimeError:
        pass

    entry = AuditLog(
        user_id=user_id,
        username=username,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        method=method,
        endpoint=endpoint,
        ip_address=ip_address,
        status_code=status_code,
        details=details,
    )
    db.session.add(entry)
    db.session.commit()
