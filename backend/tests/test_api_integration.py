"""End-to-end Flask REST API integration tests."""

import json


def test_unauthenticated_access_is_rejected(client):
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/dashboard/overview").status_code == 401
    assert client.get("/api/threats").status_code == 401
    assert client.get("/api/incidents").status_code == 401


def test_end_to_end_soc_workflow(client, auth_headers):
    # 1. Inject synthetic port scan scenario (DEMO tagged)
    inj = client.post("/api/demo/inject", json={"scenario": "port_scan"}, headers=auth_headers)
    assert inj.status_code == 200
    inj_data = inj.get_json()
    assert inj_data["events_saved"] >= 13
    assert inj_data["alerts_generated"] >= 1

    # 2. Dashboard overview & traffic
    ov = client.get("/api/dashboard/overview?mode=demo", headers=auth_headers)
    assert ov.status_code == 200
    assert ov.get_json()["kpis"]["total_packets"] >= 13
    assert ov.get_json()["contains_synthetic_data"] is True

    # 3. Threats & Incident correlation
    threats_resp = client.get("/api/threats?mode=demo", headers=auth_headers)
    assert threats_resp.status_code == 200
    threats = threats_resp.get_json()["threats"]
    assert len(threats) >= 1

    inc_resp = client.get("/api/incidents?mode=demo", headers=auth_headers)
    assert inc_resp.status_code == 200
    incidents = inc_resp.get_json()["incidents"]
    assert len(incidents) >= 1
    inc_uid = incidents[0]["incident_uid"]

    # 4. Incident lifecycle update + analyst note
    patch_inc = client.patch(
        f"/api/incidents/{inc_uid}",
        json={"status": "Investigating", "assigned_to": "analyst"},
        headers=auth_headers,
    )
    assert patch_inc.status_code == 200
    assert patch_inc.get_json()["incident"]["status"] == "Investigating"

    note_resp = client.post(
        f"/api/incidents/{inc_uid}/notes",
        json={"content": "Verified synthetic port scan in lab."},
        headers=auth_headers,
    )
    assert note_resp.status_code == 201
    assert len(note_resp.get_json()["incident"]["notes"]) == 1

    # 5. AI analytics statistics & prediction
    ai_stats = client.get("/api/ai/statistics", headers=auth_headers)
    assert ai_stats.status_code == 200
    assert ai_stats.get_json()["total_analyzed_samples"] >= 13

    ai_pred = client.post("/api/ai/analyze", json={"action": "predict"}, headers=auth_headers)
    assert ai_pred.status_code == 200
    assert ai_pred.get_json()["analyzed_groups"] >= 1

    # 6. Authorized VAPT scope enforcement & Burp import
    blocked_vapt = client.post(
        "/api/assessment/run",
        json={"target_url": "https://unauthorized-external.example.com"},
        headers=auth_headers,
    )
    assert blocked_vapt.status_code == 403

    burp_import = client.post(
        "/api/assessment/import-burp",
        json={
            "target_url": "http://127.0.0.1:5050",
            "format": "json",
            "content": json.dumps(
                {
                    "issues": [
                        {
                            "name": "Missing CSP",
                            "severity": "Medium",
                            "evidence": "Manual test",
                        }
                    ]
                }
            ),
        },
        headers=auth_headers,
    )
    assert burp_import.status_code == 201

    # 7. Nmap unauthorized scope enforcement
    blocked_nmap = client.post(
        "/api/network/discover",
        json={"target": "8.8.8.8"},
        headers=auth_headers,
    )
    assert blocked_nmap.status_code == 403

    # 8. ReportLab PDF report generation & download
    rpt = client.post(
        "/api/reports/generate",
        json={"period_hours": 24, "mode_scope": "ALL"},
        headers=auth_headers,
    )
    assert rpt.status_code == 201
    report_uid = rpt.get_json()["report"]["report_uid"]

    dl = client.get(f"/api/reports/{report_uid}/download", headers=auth_headers)
    assert dl.status_code == 200
    assert dl.data[:4] == b"%PDF"

    # 9. Settings update persistence & API Security overview
    patch_set = client.patch(
        "/api/settings",
        json={"port_scan_port_threshold": 12},
        headers=auth_headers,
    )
    assert patch_set.status_code == 200
    assert patch_set.get_json()["settings"]["port_scan_port_threshold"] == 12

    sec_ov = client.get("/api/security/overview", headers=auth_headers)
    assert sec_ov.status_code == 200
    assert len(sec_ov.get_json()["endpoints"]) >= 15
