"""Automatic Alert-to-Incident Correlation Engine for NetSentinel."""

from datetime import datetime, timedelta, timezone
import json
from typing import Any

from ..detection.risk_scorer import aggregate_incident_risk
from ..models import Incident, IncidentHistory, ThreatAlert, db

RECOMMENDED_ACTIONS_BY_CATEGORY = {
    "PORT_SCAN": [
        "Verify whether the source IP belongs to an authorized vulnerability scanner or admin host.",
        "Review firewall ingress rules and exposed service ports on the target host.",
        "Monitor the source IP for follow-on authentication attempts or lateral movement.",
    ],
    "CONNECTION_FLOOD": [
        "Inspect connection state tables and application rate-limiting thresholds on the target service.",
        "Check upstream load balancer or reverse proxy logs for abnormal request bursts.",
        "Validate source host health to rule out misconfigured retry loops or compromised workloads.",
    ],
    "DNS_ANOMALY": [
        "Inspect queried domains and DNS record types (e.g., TXT/NULL) for tunneling or DGA indicators.",
        "Correlate source host process telemetry with outbound DNS resolver logs.",
        "Check local DNS cache and threat intelligence feeds for queried domains.",
    ],
    "TRAFFIC_ANOMALY": [
        "Baseline normal bandwidth and packet rates for this subnet and time window.",
        "Inspect top destination hosts and ports associated with the traffic burst.",
        "Verify no unauthorized large data transfers or backup jobs are running.",
    ],
    "ML_ANOMALY": [
        "Review extracted behavioral features against historical host baselines.",
        "Cross-check with rule-based alerts before escalating; ML anomalies alone do not confirm an attack.",
    ],
}


def correlate_alert_to_incident(
    alert: ThreatAlert, correlation_window_seconds: int = 300
) -> Incident:
    """Correlate a ThreatAlert into an existing active Incident or create a new one.

    Correlation criteria:
      - Same source IP
      - Active lifecycle status (Detected, Open, Investigating)
      - Within correlation time window
      - Same synthetic/live classification (never mix DEMO and LIVE incidents)
    """
    now = alert.timestamp or datetime.now(timezone.utc).replace(tzinfo=None)
    window_start = now - timedelta(seconds=correlation_window_seconds)

    candidate = (
        Incident.query.filter(
            Incident.src_ip == alert.src_ip,
            Incident.is_synthetic == alert.is_synthetic,
            Incident.status.in_(["Detected", "Open", "Investigating"]),
            Incident.updated_at >= window_start,
        )
        .order_by(Incident.updated_at.desc())
        .first()
    )

    if candidate:
        alert.incident_id = candidate.id
        alert.status = "CORRELATED"

        existing_alerts = ThreatAlert.query.filter_by(incident_id=candidate.id).all()
        all_alerts = list({a.id: a for a in [*existing_alerts, alert]}.values())
        scores = [a.risk_score for a in all_alerts]
        categories = sorted({a.category for a in all_alerts})
        new_score, new_severity = aggregate_incident_risk(scores, len(categories))

        evidence = json.loads(candidate.evidence_json or "{}")
        evidence_alerts = evidence.get("alert_uids", [])
        if alert.alert_uid not in evidence_alerts:
            evidence_alerts.append(alert.alert_uid)
        evidence["alert_uids"] = evidence_alerts
        evidence["categories"] = categories
        evidence["latest_evidence"] = json.loads(alert.evidence_json or "{}")

        timeline = json.loads(candidate.timeline_json or "[]")
        timeline.append(
            {
                "timestamp": now.isoformat() + "Z",
                "event": f"Correlated {alert.category} alert ({alert.alert_uid}, risk={alert.risk_score})",
            }
        )

        actions = list(
            dict.fromkeys(
                json.loads(candidate.recommended_actions_json or "[]")
                + RECOMMENDED_ACTIONS_BY_CATEGORY.get(alert.category, [])
            )
        )

        candidate.alert_count = len(all_alerts)
        candidate.risk_score = new_score
        candidate.severity = new_severity
        candidate.category = ", ".join(categories)[:64]
        candidate.dst_ip = candidate.dst_ip or alert.dst_ip
        candidate.evidence_json = json.dumps(evidence)
        candidate.timeline_json = json.dumps(timeline[-50:])
        candidate.recommended_actions_json = json.dumps(actions)
        candidate.updated_at = now

        hist = IncidentHistory(
            incident_id=candidate.id,
            actor_username="correlation-engine",
            action="ALERT_CORRELATED",
            old_status=candidate.status,
            new_status=candidate.status,
            details=f"Correlated {alert.alert_uid} ({alert.category}); updated risk={new_score} ({new_severity}).",
        )
        db.session.add(hist)
        return candidate

    # Create a new Incident
    actions = RECOMMENDED_ACTIONS_BY_CATEGORY.get(
        alert.category, RECOMMENDED_ACTIONS_BY_CATEGORY["ML_ANOMALY"]
    )
    incident = Incident(
        title=f"{alert.category.replace('_', ' ').title()} Activity from {alert.src_ip}",
        category=alert.category,
        severity=alert.severity,
        status="Detected",
        src_ip=alert.src_ip,
        dst_ip=alert.dst_ip,
        risk_score=alert.risk_score,
        alert_count=1,
        evidence_json=json.dumps(
            {
                "alert_uids": [alert.alert_uid],
                "categories": [alert.category],
                "latest_evidence": json.loads(alert.evidence_json or "{}"),
            }
        ),
        recommended_actions_json=json.dumps(actions),
        timeline_json=json.dumps(
            [
                {
                    "timestamp": now.isoformat() + "Z",
                    "event": f"Incident created from {alert.category} alert ({alert.alert_uid}, risk={alert.risk_score})",
                }
            ]
        ),
        is_synthetic=alert.is_synthetic,
        detected_at=now,
        updated_at=now,
    )
    db.session.add(incident)
    db.session.flush()  # Obtain incident.id

    alert.incident_id = incident.id
    alert.status = "CORRELATED"

    hist = IncidentHistory(
        incident_id=incident.id,
        actor_username="correlation-engine",
        action="INCIDENT_CREATED",
        old_status=None,
        new_status="Detected",
        details=f"Initial alert {alert.alert_uid} ({alert.category}) risk={alert.risk_score}.",
    )
    db.session.add(hist)
    return incident
