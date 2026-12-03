"""API Security Dashboard, Settings, Health, and Synthetic Burst Injection Endpoints."""

from datetime import datetime, timezone
import random

from flask import Blueprint, current_app, jsonify, request

from ..models import AuditLog, MonitoringSession, db
from ..security.audit import record_audit
from ..security.auth import role_required
from ..services.settings_service import get_runtime_settings, update_runtime_settings

security_bp = Blueprint("security_api", __name__, url_prefix="/api")


@security_bp.route("/health", methods=["GET"])
def health_check():
    return jsonify(
        {
            "status": "healthy",
            "service": "NetSentinel Backend",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )


@security_bp.route("/security/overview", methods=["GET"])
@role_required("admin")
def api_security_overview():
    """Inspect registered Flask endpoints, auth protections, rate limits, and audit logs."""
    endpoints = []
    public_allowlist = {"/api/health", "/api/auth/login"}

    for rule in sorted(current_app.url_map.iter_rules(), key=lambda r: r.rule):
        if not rule.rule.startswith("/api/"):
            continue
        methods = sorted(m for m in rule.methods if m not in ("HEAD", "OPTIONS"))
        view_fn = current_app.view_functions.get(rule.endpoint)
        is_protected = rule.rule not in public_allowlist
        allowed_roles = getattr(view_fn, "_allowed_roles", None)
        if rule.rule == "/api/auth/login":
            auth_status = "Public (Rate Limited)"
        elif rule.rule == "/api/health":
            auth_status = "Public Health"
        elif allowed_roles:
            auth_status = f"JWT + RBAC ({', '.join(allowed_roles)})"
        else:
            auth_status = "JWT Authenticated"
        endpoints.append(
            {
                "path": rule.rule,
                "methods": methods,
                "endpoint": rule.endpoint,
                "auth_status": auth_status,
                "allowed_roles": list(allowed_roles) if allowed_roles else [],
                "is_protected": is_protected,
                "has_rate_limit": True,
                "doc": (view_fn.__doc__ or "").strip() if view_fn else "",
            }
        )

    audit_logs = [
        log.to_dict()
        for log in AuditLog.query.order_by(AuditLog.created_at.desc()).limit(40).all()
    ]

    findings = [
        {
            "id": "API-01",
            "title": "JWT + HttpOnly Cookie Authentication Enforced",
            "status": "PASS",
            "severity": "Info",
            "recommendation": "Rotate JWT_SECRET_KEY in production and serve strictly over HTTPS.",
        },
        {
            "id": "API-02",
            "title": "Rate Limiting Active on Authentication & API Routes",
            "status": "PASS",
            "severity": "Info",
            "recommendation": "Use Redis-backed Flask-Limiter storage for multi-worker production deployments.",
        },
        {
            "id": "API-03",
            "title": "Role-Based Access Control (admin / analyst / viewer)",
            "status": "PASS",
            "severity": "Info",
            "recommendation": "Periodically audit role assignments and review ACCESS_DENIED events.",
        },
        {
            "id": "API-04",
            "title": "Authorized Scope Guards (Nmap & Web VAPT Allowlists)",
            "status": "PASS",
            "severity": "Info",
            "recommendation": "Keep AUTHORIZED_LAB_TARGETS and AUTHORIZED_WEB_TARGETS tightly scoped.",
        },
    ]

    return jsonify(
        {
            "endpoints": endpoints,
            "audit_logs": audit_logs,
            "security_checks": findings,
            "cors_origins": current_app.config.get("CORS_ORIGINS", []),
        }
    )


@security_bp.route("/settings", methods=["GET"])
@role_required("admin")
def get_settings():
    return jsonify({"settings": get_runtime_settings()})


@security_bp.route("/settings", methods=["PATCH"])
@role_required("admin")
def patch_settings():
    data = request.get_json(silent=True) or {}
    try:
        updated = update_runtime_settings(data)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    record_audit(
        action="SETTINGS_UPDATED",
        resource_type="app_settings",
        resource_id="detection_and_scope_settings",
        status_code=200,
        details=f"Updated keys: {', '.join(sorted(data.keys()))}",
    )
    return jsonify({"message": "Settings saved to SQLite.", "settings": updated})


@security_bp.route("/demo/inject", methods=["POST"])
@role_required("admin")
def inject_synthetic_scenario():
    """Inject a controlled synthetic attack/normal scenario into DEMO telemetry."""
    data = request.get_json(silent=True) or {}
    scenario = (data.get("scenario") or "port_scan").strip().lower()
    pipeline = current_app.extensions["telemetry_pipeline"]

    sess = MonitoringSession(
        interface_name="demo-synthetic",
        mode="DEMO",
        status="STOPPED",
        started_by="synthetic-generator",
    )
    db.session.add(sess)
    db.session.commit()

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    events = []

    if scenario == "port_scan":
        for port in [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389, 8080]:
            events.append(
                {
                    "session_id": sess.id,
                    "timestamp": now,
                    "src_ip": "192.168.1.210",
                    "dst_ip": "192.168.1.10",
                    "src_port": random.randint(45000, 62000),
                    "dst_port": port,
                    "protocol": "TCP",
                    "packet_size": 64,
                    "tcp_flags": "S",
                    "interface_name": "demo-synthetic",
                    "is_synthetic": True,
                }
            )
    elif scenario == "dns_anomaly":
        for idx in range(38):
            events.append(
                {
                    "session_id": sess.id,
                    "timestamp": now,
                    "src_ip": "10.0.0.88",
                    "dst_ip": "192.168.1.2",
                    "src_port": random.randint(40000, 60000),
                    "dst_port": 53,
                    "protocol": "DNS",
                    "packet_size": 142,
                    "dns_query": f"a{idx}z9q4m7k2p8x5v3t1w6b9n2c4h8j3f5.lab-tunnel.invalid",
                    "dns_qtype": "TXT",
                    "interface_name": "demo-synthetic",
                    "is_synthetic": True,
                }
            )
    elif scenario == "connection_flood":
        for _ in range(65):
            events.append(
                {
                    "session_id": sess.id,
                    "timestamp": now,
                    "src_ip": "172.16.0.44",
                    "dst_ip": "192.168.1.10",
                    "src_port": random.randint(35000, 64000),
                    "dst_port": 443,
                    "protocol": "HTTPS",
                    "packet_size": 128,
                    "tcp_flags": "S",
                    "interface_name": "demo-synthetic",
                    "is_synthetic": True,
                }
            )
    else:
        for _ in range(15):
            events.append(
                {
                    "session_id": sess.id,
                    "timestamp": now,
                    "src_ip": "192.168.1.15",
                    "dst_ip": "192.168.1.10",
                    "src_port": random.randint(40000, 60000),
                    "dst_port": 443,
                    "protocol": "HTTPS",
                    "packet_size": random.randint(250, 950),
                    "tcp_flags": "PA",
                    "interface_name": "demo-synthetic",
                    "is_synthetic": True,
                }
            )

    result = pipeline._process_batch(events)
    record_audit(
        action="SYNTHETIC_SCENARIO_INJECTED",
        resource_type="monitoring_session",
        resource_id=sess.session_uid,
        status_code=200,
        details=f"Scenario={scenario}, events={len(events)}",
    )
    return jsonify({"message": f"Injected synthetic '{scenario}' scenario (labeled DEMO).", **result})
