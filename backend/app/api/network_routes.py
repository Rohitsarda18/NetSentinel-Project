"""Network Monitoring, Packet Stream & Network Intelligence APIs (/api/network/*)."""

from collections import Counter
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import func

from ..models import MonitoringSession, NetworkAsset, NetworkEvent, db, utcnow
from ..monitoring.packet_capture import discover_interfaces
from ..security.audit import record_audit
from ..security.auth import role_required
from ..security.validators import validate_bpf_filter, validate_port
from ..services.network_intel import run_authorized_nmap_discovery
from ..services.settings_service import get_runtime_settings

network_bp = Blueprint("network", __name__, url_prefix="/api/network")


@network_bp.route("/interfaces", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def list_interfaces():
    settings = get_runtime_settings()
    interfaces = discover_interfaces(settings.get("authorized_interfaces", []))
    return jsonify({"interfaces": interfaces})


@network_bp.route("/status", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def capture_status():
    pipeline = current_app.extensions["telemetry_pipeline"]
    return jsonify(pipeline.capture_manager.get_status())


@network_bp.route("/start", methods=["POST"])
@role_required("admin")
def start_monitoring():
    data = request.get_json(silent=True) or {}
    interface_name = (data.get("interface") or "").strip()
    mode = (data.get("mode") or "DEMO").strip().upper()
    bpf_filter = data.get("bpf_filter") or ""

    if mode not in ("LIVE", "DEMO"):
        return jsonify({"error": "mode must be LIVE or DEMO."}), 400

    settings = get_runtime_settings()
    interfaces = discover_interfaces(settings.get("authorized_interfaces", []))
    if not interface_name:
        # Pick first authorized active interface
        auth_up = [i for i in interfaces if i["is_authorized"] and i["is_up"]]
        interface_name = auth_up[0]["name"] if auth_up else (interfaces[0]["name"] if interfaces else "lo0")

    matched = next((i for i in interfaces if i["name"] == interface_name), None)
    if not matched:
        return jsonify({"error": f"Unknown network interface '{interface_name}'."}), 400
    if not matched["is_authorized"]:
        return jsonify(
            {
                "error": (
                    f"Interface '{interface_name}' is not in authorized_interfaces. "
                    "Update Settings to authorize it."
                )
            }
        ), 403

    try:
        clean_bpf = validate_bpf_filter(bpf_filter)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    pipeline = current_app.extensions["telemetry_pipeline"]
    if pipeline.capture_manager.is_running:
        return jsonify({"error": "Monitoring is already running. Stop current session first."}), 409

    session_row = MonitoringSession(
        interface_name=interface_name,
        mode=mode,
        status="RUNNING",
        started_by=g.current_user.username,
        bpf_filter=clean_bpf or None,
    )
    db.session.add(session_row)
    db.session.commit()

    if mode == "LIVE":
        ok, msg = pipeline.capture_manager.start_live(
            interface_name=interface_name,
            session_id=session_row.id,
            bpf_filter=clean_bpf,
        )
    else:
        ok, msg = pipeline.capture_manager.start_demo(
            interface_name=interface_name,
            session_id=session_row.id,
        )

    if not ok:
        session_row.status = "ERROR"
        session_row.error_message = msg
        session_row.stopped_at = utcnow()
        db.session.commit()
        return jsonify({"error": msg}), 500

    record_audit(
        action=f"MONITORING_START_{mode}",
        resource_type="monitoring_session",
        resource_id=session_row.session_uid,
        status_code=200,
        details=f"Interface={interface_name}, BPF={clean_bpf or 'none'}",
    )
    return jsonify(
        {
            "message": msg,
            "session": session_row.to_dict(),
            "status": pipeline.capture_manager.get_status(),
        }
    )


@network_bp.route("/stop", methods=["POST"])
@role_required("admin")
def stop_monitoring():
    pipeline = current_app.extensions["telemetry_pipeline"]
    stop_info = pipeline.capture_manager.stop()

    sid = stop_info.get("session_id")
    session_dict = None
    if sid:
        sess = db.session.get(MonitoringSession, sid)
        if sess:
            sess.status = "STOPPED"
            sess.stopped_at = utcnow()
            db.session.commit()
            session_dict = sess.to_dict()

    record_audit(
        action="MONITORING_STOP",
        resource_type="monitoring_session",
        resource_id=str(sid) if sid else None,
        status_code=200,
        details=f"Stopped {stop_info.get('previous_mode')} capture.",
    )
    return jsonify(
        {
            "message": "Monitoring stopped cleanly.",
            "stop_info": stop_info,
            "session": session_dict,
            "status": pipeline.capture_manager.get_status(),
        }
    )


@network_bp.route("/events", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def get_events():
    src_ip = (request.args.get("src_ip") or "").strip()
    dst_ip = (request.args.get("dst_ip") or "").strip()
    protocol = (request.args.get("protocol") or "").strip().upper()
    port_raw = request.args.get("port")
    minutes = request.args.get("minutes")
    mode = (request.args.get("mode") or "all").lower()
    limit = min(200, max(1, int(request.args.get("limit", 100))))
    page = max(1, int(request.args.get("page", 1)))

    q = NetworkEvent.query
    if mode == "live":
        q = q.filter(NetworkEvent.is_synthetic.is_(False))
    elif mode == "demo":
        q = q.filter(NetworkEvent.is_synthetic.is_(True))

    if src_ip:
        q = q.filter(NetworkEvent.src_ip.contains(src_ip))
    if dst_ip:
        q = q.filter(NetworkEvent.dst_ip.contains(dst_ip))
    if protocol and protocol != "ALL":
        q = q.filter(NetworkEvent.protocol == protocol)
    if port_raw:
        try:
            port_num = validate_port(port_raw)
            if port_num is not None:
                q = q.filter(
                    (NetworkEvent.src_port == port_num) | (NetworkEvent.dst_port == port_num)
                )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
    if minutes:
        since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=int(minutes))
        q = q.filter(NetworkEvent.timestamp >= since)

    total = q.count()
    events = (
        q.order_by(NetworkEvent.timestamp.desc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )

    return jsonify(
        {
            "total": total,
            "page": page,
            "limit": limit,
            "events": [e.to_dict() for e in events],
        }
    )


@network_bp.route("/intelligence", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def network_intelligence():
    settings = get_runtime_settings()
    interfaces = discover_interfaces(settings.get("authorized_interfaces", []))

    events = NetworkEvent.query.order_by(NetworkEvent.timestamp.desc()).limit(1500).all()
    proto_counts = Counter(e.protocol for e in events)
    host_counts = Counter()
    port_counts = Counter()
    dns_domains = Counter()
    connections = Counter()

    for e in events:
        host_counts[e.src_ip] += 1
        host_counts[e.dst_ip] += 1
        if e.dst_port:
            port_counts[e.dst_port] += 1
        if e.dns_query:
            dns_domains[e.dns_query] += 1
        connections[(e.src_ip, e.dst_ip, e.dst_port or "-", e.protocol)] += 1

    assets = NetworkAsset.query.order_by(NetworkAsset.last_seen.desc()).all()
    raw_targets = settings.get("authorized_lab_targets", [])
    visible_targets = raw_targets if g.current_user.role == "admin" else [
        t for t in raw_targets if "/" not in t
    ]

    return jsonify(
        {
            "interfaces": interfaces,
            "authorized_lab_targets": visible_targets,
            "protocol_distribution": [{"protocol": k, "count": v} for k, v in proto_counts.most_common()],
            "top_communicating_hosts": [{"ip": ip, "packets": cnt} for ip, cnt in host_counts.most_common(10)],
            "destination_port_stats": [{"port": port, "count": cnt} for port, cnt in port_counts.most_common(12)],
            "dns_statistics": {
                "total_queries": sum(dns_domains.values()),
                "unique_domains": len(dns_domains),
                "top_domains": [{"domain": d, "count": c} for d, c in dns_domains.most_common(10)],
            },
            "connection_metadata": [
                {
                    "src_ip": k[0],
                    "dst_ip": k[1],
                    "dst_port": k[2],
                    "protocol": k[3],
                    "packets": cnt,
                }
                for k, cnt in connections.most_common(20)
            ],
            "discovered_assets": [a.to_dict() for a in assets],
        }
    )


@network_bp.route("/discover", methods=["POST"])
@role_required("admin", "analyst")
def discover_assets():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "127.0.0.1").strip()
    profile = (data.get("profile") or "quick").strip().lower()
    if profile not in ("quick", "service"):
        profile = "quick"

    settings = get_runtime_settings()
    try:
        result = run_authorized_nmap_discovery(
            target=target,
            authorized_targets=settings.get("authorized_lab_targets", []),
            scan_profile=profile,
        )
    except PermissionError as exc:
        record_audit(
            action="NMAP_BLOCKED_UNAUTHORIZED",
            resource_type="network_discovery",
            resource_id=target,
            status_code=403,
            details=str(exc),
        )
        return jsonify({"error": str(exc)}), 403
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Nmap discovery failed: {exc}"}), 500

    record_audit(
        action="NMAP_DISCOVERY",
        resource_type="network_discovery",
        resource_id=target,
        status_code=200,
        details=f"Hosts discovered={result['hosts_discovered']}",
    )
    return jsonify(result)
