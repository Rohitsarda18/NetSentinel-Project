"""Threat Alerts & Incident Response Center APIs (/api/threats/*, /api/incidents/*)."""

from collections import Counter
from datetime import datetime, timezone
import json

from flask import Blueprint, current_app, g, jsonify, request

from ..models import Incident, IncidentHistory, IncidentNote, ThreatAlert, db, utcnow
from ..security.audit import record_audit
from ..security.auth import role_required
from ..security.validators import VALID_INCIDENT_STATUSES

threats_bp = Blueprint("threats", __name__, url_prefix="/api/threats")
incidents_bp = Blueprint("incidents", __name__, url_prefix="/api/incidents")


def _find_alert(id_or_uid: str) -> ThreatAlert | None:
    if str(id_or_uid).isdigit():
        return db.session.get(ThreatAlert, int(id_or_uid))
    return ThreatAlert.query.filter_by(alert_uid=id_or_uid).first()


def _find_incident(id_or_uid: str) -> Incident | None:
    if str(id_or_uid).isdigit():
        return db.session.get(Incident, int(id_or_uid))
    return Incident.query.filter_by(incident_uid=id_or_uid).first()


@threats_bp.route("", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def list_threats():
    severity = (request.args.get("severity") or "").strip()
    category = (request.args.get("category") or "").strip()
    status = (request.args.get("status") or "").strip()
    search = (request.args.get("search") or "").strip()
    mode = (request.args.get("mode") or "all").lower()
    limit = min(200, max(1, int(request.args.get("limit", 100))))

    q = ThreatAlert.query
    if mode == "live":
        q = q.filter(ThreatAlert.is_synthetic.is_(False))
    elif mode == "demo":
        q = q.filter(ThreatAlert.is_synthetic.is_(True))
    if severity and severity != "ALL":
        q = q.filter(ThreatAlert.severity == severity)
    if category and category != "ALL":
        q = q.filter(ThreatAlert.category == category)
    if status and status != "ALL":
        q = q.filter(ThreatAlert.status == status)
    if search:
        q = q.filter(
            (ThreatAlert.src_ip.contains(search))
            | (ThreatAlert.title.contains(search))
            | (ThreatAlert.alert_uid.contains(search))
        )

    total = q.count()
    alerts = q.order_by(ThreatAlert.timestamp.desc()).limit(limit).all()
    return jsonify({"total": total, "threats": [a.to_dict() for a in alerts]})


@threats_bp.route("/statistics", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def threat_statistics():
    mode = (request.args.get("mode") or "all").lower()
    q = ThreatAlert.query
    if mode == "live":
        q = q.filter(ThreatAlert.is_synthetic.is_(False))
    elif mode == "demo":
        q = q.filter(ThreatAlert.is_synthetic.is_(True))

    alerts = q.all()
    sev = Counter(a.severity for a in alerts)
    cat = Counter(a.category for a in alerts)
    status = Counter(a.status for a in alerts)
    avg_risk = round(sum(a.risk_score for a in alerts) / len(alerts), 1) if alerts else 0

    return jsonify(
        {
            "total_alerts": len(alerts),
            "average_risk_score": avg_risk,
            "by_severity": {k: sev.get(k, 0) for k in ("Critical", "High", "Medium", "Low")},
            "by_category": dict(cat),
            "by_status": dict(status),
        }
    )


@threats_bp.route("/<id_or_uid>", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def get_threat(id_or_uid: str):
    alert = _find_alert(id_or_uid)
    if not alert:
        return jsonify({"error": "Threat alert not found."}), 404
    return jsonify({"threat": alert.to_dict()})


@threats_bp.route("/<id_or_uid>", methods=["PATCH"])
@role_required("admin", "analyst")
def update_threat_status(id_or_uid: str):
    alert = _find_alert(id_or_uid)
    if not alert:
        return jsonify({"error": "Threat alert not found."}), 404

    data = request.get_json(silent=True) or {}
    new_status = (data.get("status") or "").strip().upper()
    if new_status not in ("OPEN", "ACKNOWLEDGED", "CORRELATED", "FALSE_POSITIVE"):
        return jsonify({"error": "Invalid threat alert status."}), 400

    old_status = alert.status
    alert.status = new_status
    db.session.commit()

    if new_status == "FALSE_POSITIVE" and old_status != "FALSE_POSITIVE":
        pipeline = current_app.extensions["telemetry_pipeline"]
        pipeline.ml_engine.record_false_positive()

    record_audit(
        action="THREAT_STATUS_UPDATED",
        resource_type="threat_alert",
        resource_id=alert.alert_uid,
        status_code=200,
        details=f"{old_status} -> {new_status}",
    )
    return jsonify({"threat": alert.to_dict()})


@incidents_bp.route("", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def list_incidents():
    status = (request.args.get("status") or "").strip()
    severity = (request.args.get("severity") or "").strip()
    search = (request.args.get("search") or "").strip()
    mode = (request.args.get("mode") or "all").lower()

    q = Incident.query
    if mode == "live":
        q = q.filter(Incident.is_synthetic.is_(False))
    elif mode == "demo":
        q = q.filter(Incident.is_synthetic.is_(True))
    if status and status != "ALL":
        q = q.filter(Incident.status == status)
    if severity and severity != "ALL":
        q = q.filter(Incident.severity == severity)
    if search:
        q = q.filter(
            (Incident.incident_uid.contains(search))
            | (Incident.src_ip.contains(search))
            | (Incident.title.contains(search))
        )

    incidents = q.order_by(Incident.updated_at.desc()).limit(150).all()
    return jsonify({"total": len(incidents), "incidents": [i.to_dict() for i in incidents]})


@incidents_bp.route("/<id_or_uid>", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def get_incident(id_or_uid: str):
    inc = _find_incident(id_or_uid)
    if not inc:
        return jsonify({"error": "Incident not found."}), 404
    return jsonify({"incident": inc.to_dict(include_relations=True)})


@incidents_bp.route("/<id_or_uid>", methods=["PATCH"])
@role_required("admin", "analyst")
def update_incident(id_or_uid: str):
    inc = _find_incident(id_or_uid)
    if not inc:
        return jsonify({"error": "Incident not found."}), 404

    data = request.get_json(silent=True) or {}
    new_status = data.get("status")
    assigned_to = data.get("assigned_to")
    old_status = inc.status

    if new_status:
        if new_status not in VALID_INCIDENT_STATUSES:
            return jsonify({"error": f"Invalid status. Allowed: {sorted(VALID_INCIDENT_STATUSES)}"}), 400
        inc.status = new_status
        if new_status in ("Resolved", "False Positive"):
            inc.resolved_at = utcnow()
        else:
            inc.resolved_at = None

        timeline = json.loads(inc.timeline_json or "[]")
        timeline.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": f"Status changed from {old_status} to {new_status} by {g.current_user.username}",
            }
        )
        inc.timeline_json = json.dumps(timeline[-50:])

        if new_status == "False Positive" and old_status != "False Positive":
            pipeline = current_app.extensions["telemetry_pipeline"]
            pipeline.ml_engine.record_false_positive()

    if assigned_to is not None:
        inc.assigned_to = assigned_to.strip() or None

    inc.updated_at = utcnow()
    hist = IncidentHistory(
        incident_id=inc.id,
        actor_id=g.current_user.id,
        actor_username=g.current_user.username,
        action="STATUS_UPDATED" if new_status else "INCIDENT_UPDATED",
        old_status=old_status,
        new_status=inc.status,
        details=f"Assigned={inc.assigned_to or 'unassigned'}",
    )
    db.session.add(hist)
    db.session.commit()

    record_audit(
        action="INCIDENT_UPDATED",
        resource_type="incident",
        resource_id=inc.incident_uid,
        status_code=200,
        details=f"{old_status} -> {inc.status}",
    )

    socketio = current_app.extensions.get("socketio")
    if socketio:
        socketio.emit("incident_update", inc.to_dict())

    return jsonify({"incident": inc.to_dict(include_relations=True)})


@incidents_bp.route("/<id_or_uid>/notes", methods=["POST"])
@role_required("admin", "analyst")
def add_incident_note(id_or_uid: str):
    inc = _find_incident(id_or_uid)
    if not inc:
        return jsonify({"error": "Incident not found."}), 404

    data = request.get_json(silent=True) or {}
    content = (data.get("content") or "").strip()
    if not content or len(content) > 4000:
        return jsonify({"error": "Note content is required (max 4000 characters)."}), 400

    note = IncidentNote(
        incident_id=inc.id,
        author_id=g.current_user.id,
        author_username=g.current_user.username,
        content=content,
    )
    db.session.add(note)

    timeline = json.loads(inc.timeline_json or "[]")
    timeline.append(
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": f"Analyst note added by {g.current_user.username}",
        }
    )
    inc.timeline_json = json.dumps(timeline[-50:])
    inc.updated_at = utcnow()

    hist = IncidentHistory(
        incident_id=inc.id,
        actor_id=g.current_user.id,
        actor_username=g.current_user.username,
        action="NOTE_ADDED",
        old_status=inc.status,
        new_status=inc.status,
        details=content[:180],
    )
    db.session.add(hist)
    db.session.commit()

    record_audit(
        action="INCIDENT_NOTE_ADDED",
        resource_type="incident",
        resource_id=inc.incident_uid,
        status_code=201,
        details="Added analyst investigation note.",
    )
    return jsonify({"note": note.to_dict(), "incident": inc.to_dict(include_relations=True)}), 201
