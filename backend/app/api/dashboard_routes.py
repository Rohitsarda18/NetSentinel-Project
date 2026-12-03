"""Dashboard Telemetry & Visualization APIs (/api/dashboard/*)."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, jsonify, request
from sqlalchemy import func

from ..models import Incident, MonitoringSession, NetworkEvent, ThreatAlert, db
from ..security.auth import role_required

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")


def _apply_mode_filter(query, model, mode_param: str):
    if mode_param == "live":
        return query.filter(model.is_synthetic.is_(False))
    if mode_param == "demo":
        return query.filter(model.is_synthetic.is_(True))
    return query


@dashboard_bp.route("/overview", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def overview():
    pipeline = current_app.extensions["telemetry_pipeline"]
    capture_status = pipeline.capture_manager.get_status()
    mode_param = (request.args.get("mode") or "auto").lower()

    # Determine effective display scope without mixing live and synthetic unlabelled
    if mode_param == "auto":
        effective_scope = "live" if capture_status["mode"] == "LIVE" else (
            "demo" if capture_status["mode"] == "DEMO" else "all"
        )
    else:
        effective_scope = mode_param

    ev_q = _apply_mode_filter(NetworkEvent.query, NetworkEvent, effective_scope)
    al_q = _apply_mode_filter(ThreatAlert.query, ThreatAlert, effective_scope)
    inc_q = _apply_mode_filter(Incident.query, Incident, effective_scope)

    total_packets = ev_q.count()
    suspicious_events = ev_q.filter(NetworkEvent.is_anomalous.is_(True)).count() + al_q.count()
    critical_incidents = inc_q.filter(
        Incident.severity == "Critical",
        Incident.status.in_(["Detected", "Open", "Investigating"]),
    ).count()
    unique_src_ips = ev_q.with_entities(func.count(func.distinct(NetworkEvent.src_ip))).scalar() or 0
    total_dns_requests = ev_q.filter(
        (NetworkEvent.protocol == "DNS") | (NetworkEvent.dns_query.isnot(None))
    ).count()

    # Active connections & traffic rate over last 60 seconds
    one_min_ago = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=60)
    recent_events = ev_q.filter(NetworkEvent.timestamp >= one_min_ago).all()
    active_connections = len({(e.src_ip, e.dst_ip, e.dst_port, e.protocol) for e in recent_events})
    traffic_rate_pps = round(len(recent_events) / 60.0, 2)

    proto_rows = (
        ev_q.with_entities(NetworkEvent.protocol, func.count(NetworkEvent.id))
        .group_by(NetworkEvent.protocol)
        .all()
    )
    protocol_distribution = {proto: count for proto, count in proto_rows}

    # Separate live vs synthetic counts explicitly so dashboard never misleads
    live_packets = NetworkEvent.query.filter(NetworkEvent.is_synthetic.is_(False)).count()
    demo_packets = NetworkEvent.query.filter(NetworkEvent.is_synthetic.is_(True)).count()
    latest_session = MonitoringSession.query.order_by(MonitoringSession.started_at.desc()).first()

    return jsonify(
        {
            "monitoring_status": capture_status,
            "data_scope": effective_scope.upper(),
            "contains_synthetic_data": (
                effective_scope == "demo" or (effective_scope == "all" and demo_packets > 0)
            ),
            "kpis": {
                "total_packets": total_packets,
                "active_connections": active_connections,
                "suspicious_events": suspicious_events,
                "critical_incidents": critical_incidents,
                "unique_src_ips": unique_src_ips,
                "total_dns_requests": total_dns_requests,
                "traffic_rate_pps": traffic_rate_pps,
            },
            "split_counts": {
                "live_packets": live_packets,
                "demo_packets": demo_packets,
            },
            "protocol_distribution": protocol_distribution,
            "latest_session": latest_session.to_dict() if latest_session else None,
        }
    )


@dashboard_bp.route("/traffic", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def traffic():
    mode_param = (request.args.get("mode") or "all").lower()
    minutes = min(1440, max(5, int(request.args.get("minutes", 60))))
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=minutes)

    ev_q = _apply_mode_filter(NetworkEvent.query, NetworkEvent, mode_param).filter(
        NetworkEvent.timestamp >= since
    )
    events = ev_q.order_by(NetworkEvent.timestamp.asc()).limit(2500).all()

    # Bucket traffic by minute
    buckets: dict[str, dict] = defaultdict(
        lambda: {"time": "", "packets": 0, "bytes": 0, "anomalous": 0}
    )
    src_counts: Counter = Counter()
    port_counts: Counter = Counter()

    for ev in events:
        key = ev.timestamp.strftime("%H:%M")
        b = buckets[key]
        b["time"] = key
        b["packets"] += 1
        b["bytes"] += ev.packet_size or 0
        if ev.is_anomalous:
            b["anomalous"] += 1
        src_counts[ev.src_ip] += 1
        if ev.dst_port is not None:
            port_counts[ev.dst_port] += 1

    # Suspicious event timeline (alerts by minute)
    al_q = _apply_mode_filter(ThreatAlert.query, ThreatAlert, mode_param).filter(
        ThreatAlert.timestamp >= since
    )
    alerts = al_q.order_by(ThreatAlert.timestamp.asc()).all()
    alert_buckets: dict[str, dict] = defaultdict(
        lambda: {"time": "", "alerts": 0, "avg_risk": 0, "_scores": []}
    )
    for al in alerts:
        key = al.timestamp.strftime("%H:%M")
        ab = alert_buckets[key]
        ab["time"] = key
        ab["alerts"] += 1
        ab["_scores"].append(al.risk_score)

    suspicious_timeline = []
    for k in sorted(alert_buckets.keys()):
        entry = alert_buckets[k]
        scores = entry.pop("_scores")
        entry["avg_risk"] = round(sum(scores) / len(scores), 1) if scores else 0
        suspicious_timeline.append(entry)

    traffic_series = [buckets[k] for k in sorted(buckets.keys())]
    top_source_ips = [{"ip": ip, "count": cnt} for ip, cnt in src_counts.most_common(8)]
    top_ports = [{"port": str(port), "count": cnt} for port, cnt in port_counts.most_common(8)]

    return jsonify(
        {
            "traffic_over_time": traffic_series,
            "suspicious_timeline": suspicious_timeline,
            "top_source_ips": top_source_ips,
            "destination_ports": top_ports,
        }
    )


@dashboard_bp.route("/threats", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def threats_summary():
    mode_param = (request.args.get("mode") or "all").lower()
    al_q = _apply_mode_filter(ThreatAlert.query, ThreatAlert, mode_param)
    alerts = al_q.order_by(ThreatAlert.timestamp.desc()).limit(250).all()

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    cat_counts: Counter = Counter()
    for al in alerts:
        sev_counts[al.severity] = sev_counts.get(al.severity, 0) + 1
        cat_counts[al.category] += 1

    ev_q = _apply_mode_filter(NetworkEvent.query, NetworkEvent, mode_param)
    recent_events = [e.to_dict() for e in ev_q.order_by(NetworkEvent.timestamp.desc()).limit(20).all()]

    return jsonify(
        {
            "severity_distribution": [
                {"name": k, "value": v} for k, v in sev_counts.items()
            ],
            "category_distribution": [
                {"name": k, "value": v} for k, v in cat_counts.items()
            ],
            "recent_alerts": [a.to_dict() for a in alerts[:15]],
            "live_feed": recent_events,
        }
    )
