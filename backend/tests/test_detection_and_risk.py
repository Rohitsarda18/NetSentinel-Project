"""Unit tests for Threat Detection Engine and Dynamic Risk Scoring Engine."""

from datetime import datetime, timezone

from app.config.settings import Config
from app.detection.risk_scorer import aggregate_incident_risk, calculate_risk_score, score_to_severity
from app.detection.threat_engine import ThreatDetectionEngine


def test_risk_score_bands_and_anti_double_counting():
    assert score_to_severity(10) == "Low"
    assert score_to_severity(45) == "Medium"
    assert score_to_severity(68) == "High"
    assert score_to_severity(92) == "Critical"

    res = calculate_risk_score(
        category="PORT_SCAN",
        event_frequency=80,
        indicator_count=4,
        historical_recurrence=2,
        ml_anomaly_score=0.75,
        evidence_confidence=0.9,
    )
    assert 0 <= res["risk_score"] <= 100
    assert res["severity"] in ("High", "Critical")
    assert "category_base" in res["risk_factors"]

    # Combining 5 alerts of score 70 should NOT sum to 350, stays bounded <= 100
    combined, sev = aggregate_incident_risk([70, 70, 70, 70, 70], unique_categories=1)
    assert 70 <= combined <= 85
    assert sev in ("High", "Critical")


def test_port_scan_detection_and_cooldown():
    engine = ThreatDetectionEngine()
    settings = dict(Config.DEFAULT_DETECTION_SETTINGS)
    settings["port_scan_port_threshold"] = 5
    settings["alert_cooldown_seconds"] = 60

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    alerts_generated = []
    for port in range(20, 32):
        ev = {
            "timestamp": now,
            "src_ip": "192.168.1.50",
            "dst_ip": "192.168.1.10",
            "dst_port": port,
            "protocol": "TCP",
            "packet_size": 64,
            "is_synthetic": True,
        }
        alerts_generated.extend(engine.evaluate_event(ev, settings, ml_score=0.6))

    # Cooldown prevents repeated duplicate alerts in the same window
    assert len(alerts_generated) == 1
    assert alerts_generated[0]["category"] == "PORT_SCAN"
    assert alerts_generated[0]["evidence"]["unique_ports_count"] == 5


def test_dns_anomaly_and_connection_flood_detection():
    engine = ThreatDetectionEngine()
    settings = dict(Config.DEFAULT_DETECTION_SETTINGS)
    settings["dns_anomaly_query_threshold"] = 10
    settings["connection_flood_threshold"] = 15

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    dns_alerts = []
    for i in range(12):
        dns_alerts.extend(
            engine.evaluate_event(
                {
                    "timestamp": now,
                    "src_ip": "10.0.0.44",
                    "dst_ip": "192.168.1.2",
                    "dst_port": 53,
                    "protocol": "DNS",
                    "packet_size": 120,
                    "dns_query": f"random{i}label9x8z7q6w5e4r3t2y1u0i9o8p7a6s5d4.invalid",
                    "is_synthetic": True,
                },
                settings,
            )
        )
    assert any(a["category"] == "DNS_ANOMALY" for a in dns_alerts)

    flood_alerts = []
    for _ in range(18):
        flood_alerts.extend(
            engine.evaluate_event(
                {
                    "timestamp": now,
                    "src_ip": "172.16.0.12",
                    "dst_ip": "192.168.1.10",
                    "dst_port": 443,
                    "protocol": "HTTPS",
                    "packet_size": 128,
                    "is_synthetic": True,
                },
                settings,
            )
        )
    assert any(a["category"] == "CONNECTION_FLOOD" for a in flood_alerts)
