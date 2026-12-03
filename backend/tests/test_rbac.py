"""Comprehensive Role-Based Access Control (RBAC) tests for NetSentinel."""

import jwt

from app.config.settings import TestConfig
from app.models import AuditLog, User, db


def _login_headers(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    token = resp.get_json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_admin_can_access_all_administrative_apis(client, auth_headers):
    # Settings read + update
    assert client.get("/api/settings", headers=auth_headers).status_code == 200
    patch = client.patch(
        "/api/settings",
        json={"port_scan_port_threshold": 15, "authorized_lab_targets": ["127.0.0.1"]},
        headers=auth_headers,
    )
    assert patch.status_code == 200
    assert patch.get_json()["settings"]["port_scan_port_threshold"] == 15

    # API Security overview
    sec = client.get("/api/security/overview", headers=auth_headers)
    assert sec.status_code == 200

    # User Management CRUD
    users_list = client.get("/api/users", headers=auth_headers)
    assert users_list.status_code == 200
    assert len(users_list.get_json()["users"]) >= 2

    created = client.post(
        "/api/users",
        json={
            "username": "viewer1",
            "email": "viewer1@netsentinel.local",
            "full_name": "SOC Viewer",
            "role": "viewer",
            "password": "ViewerPass@2026",
        },
        headers=auth_headers,
    )
    assert created.status_code == 201
    uid = created.get_json()["user"]["id"]

    updated = client.patch(f"/api/users/{uid}", json={"role": "analyst"}, headers=auth_headers)
    assert updated.status_code == 200
    assert updated.get_json()["user"]["role"] == "analyst"

    deleted = client.delete(f"/api/users/{uid}", headers=auth_headers)
    assert deleted.status_code == 200


def test_analyst_blocked_from_admin_apis_with_403(client, app, auth_headers):
    analyst_headers = _login_headers(client, TestConfig.ANALYST_USERNAME, TestConfig.ANALYST_PASSWORD)

    # Cannot view or modify detection thresholds / settings
    assert client.get("/api/settings", headers=analyst_headers).status_code == 403
    assert (
        client.patch(
            "/api/settings",
            json={"port_scan_port_threshold": 5},
            headers=analyst_headers,
        ).status_code
        == 403
    )

    # Cannot modify authorized interfaces or target lists
    assert (
        client.patch(
            "/api/settings",
            json={
                "authorized_interfaces": ["en0"],
                "authorized_lab_targets": ["0.0.0.0/0"],
                "authorized_web_targets": ["https://evil.example.com"],
            },
            headers=analyst_headers,
        ).status_code
        == 403
    )

    # Cannot manage users or roles
    assert client.get("/api/users", headers=analyst_headers).status_code == 403
    assert (
        client.post(
            "/api/users",
            json={
                "username": "rogueadmin",
                "email": "rogue@netsentinel.local",
                "role": "admin",
                "password": "Password123!",
            },
            headers=analyst_headers,
        ).status_code
        == 403
    )
    assert client.patch("/api/users/2", json={"role": "admin"}, headers=analyst_headers).status_code == 403
    assert client.delete("/api/users/1", headers=analyst_headers).status_code == 403

    # Cannot access API Security configuration / system audit endpoint
    assert client.get("/api/security/overview", headers=analyst_headers).status_code == 403

    # Cannot start/stop packet capture or inject demo traffic
    assert client.post("/api/network/start", json={"mode": "DEMO"}, headers=analyst_headers).status_code == 403
    assert client.post("/api/network/stop", json={}, headers=analyst_headers).status_code == 403
    assert client.post("/api/demo/inject", json={"scenario": "port_scan"}, headers=analyst_headers).status_code == 403

    # Cannot retrain system ML model
    assert client.post("/api/ai/analyze", json={"action": "retrain"}, headers=analyst_headers).status_code == 403

    # Verify ACCESS_DENIED audit logs were recorded
    with app.app_context():
        denied_count = AuditLog.query.filter_by(action="ACCESS_DENIED", username=TestConfig.ANALYST_USERNAME).count()
        assert denied_count >= 10


def test_analyst_can_view_monitoring_and_investigate_incidents(client, auth_headers):
    # Admin injects synthetic scan so there is telemetry + incident to investigate
    inj = client.post("/api/demo/inject", json={"scenario": "port_scan"}, headers=auth_headers)
    assert inj.status_code == 200

    analyst_headers = _login_headers(client, TestConfig.ANALYST_USERNAME, TestConfig.ANALYST_PASSWORD)

    # Can view monitoring & dashboard data
    assert client.get("/api/dashboard/overview", headers=analyst_headers).status_code == 200
    assert client.get("/api/dashboard/traffic", headers=analyst_headers).status_code == 200
    assert client.get("/api/network/events", headers=analyst_headers).status_code == 200
    assert client.get("/api/network/interfaces", headers=analyst_headers).status_code == 200
    assert client.get("/api/threats", headers=analyst_headers).status_code == 200
    assert client.get("/api/ai/statistics", headers=analyst_headers).status_code == 200
    assert client.post("/api/ai/analyze", json={"action": "predict"}, headers=analyst_headers).status_code == 200

    # Network intelligence hides CIDR scope configs from analyst
    intel = client.get("/api/network/intelligence", headers=analyst_headers)
    assert intel.status_code == 200
    assert all("/" not in t for t in intel.get_json()["authorized_lab_targets"])

    # Can investigate incidents, update status, and add analyst notes
    incs = client.get("/api/incidents", headers=analyst_headers)
    assert incs.status_code == 200
    inc_uid = incs.get_json()["incidents"][0]["incident_uid"]

    upd = client.patch(
        f"/api/incidents/{inc_uid}",
        json={"status": "Investigating"},
        headers=analyst_headers,
    )
    assert upd.status_code == 200
    assert upd.get_json()["incident"]["status"] == "Investigating"

    note = client.post(
        f"/api/incidents/{inc_uid}/notes",
        json={"content": "Tier-2 analyst triaged synthetic port scan."},
        headers=analyst_headers,
    )
    assert note.status_code == 201

    # Can generate and download PDF reports
    rpt = client.post("/api/reports/generate", json={"period_hours": 24}, headers=analyst_headers)
    assert rpt.status_code == 201
    rpt_uid = rpt.get_json()["report"]["report_uid"]
    assert client.get(f"/api/reports/{rpt_uid}/download", headers=analyst_headers).status_code == 200


def test_direct_api_cannot_bypass_role_via_forged_claim_or_stale_jwt(client, app):
    # 1. Forged JWT claiming role='admin' for analyst user ID must still fail (DB is source of truth)
    with app.app_context():
        analyst = User.query.filter_by(username=TestConfig.ANALYST_USERNAME).first()
        forged_token = jwt.encode(
            {"sub": str(analyst.id), "username": analyst.username, "role": "admin"},
            app.config["JWT_SECRET_KEY"],
            algorithm="HS256",
        )
    forged_headers = {"Authorization": f"Bearer {forged_token}"}
    assert client.get("/api/settings", headers=forged_headers).status_code == 403
    assert client.get("/api/users", headers=forged_headers).status_code == 403

    # 2. If an admin is demoted in DB, existing admin JWT immediately loses admin access
    admin_headers = _login_headers(client, TestConfig.ADMIN_USERNAME, TestConfig.ADMIN_PASSWORD)
    assert client.get("/api/settings", headers=admin_headers).status_code == 200

    with app.app_context():
        admin = User.query.filter_by(username=TestConfig.ADMIN_USERNAME).first()
        admin.role = "analyst"
        db.session.commit()

    assert client.get("/api/settings", headers=admin_headers).status_code == 403
    assert client.get("/api/users", headers=admin_headers).status_code == 403
