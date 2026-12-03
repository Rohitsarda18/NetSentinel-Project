"""AI Analytics, Security Assessment (VAPT), and PDF Reporting APIs."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
import os

from flask import Blueprint, current_app, g, jsonify, request, send_file

from ..assessment.vapt_scanner import parse_burp_findings, run_authorized_passive_assessment
from ..models import (
    AssessmentFinding,
    Incident,
    NetworkEvent,
    ReportRecord,
    SecurityAssessment,
    ThreatAlert,
    db,
    utcnow,
)
from ..reporting.pdf_reporter import generate_security_pdf
from ..security.audit import record_audit
from ..security.auth import log_access_denied, role_required
from ..services.settings_service import get_runtime_settings

ai_bp = Blueprint("ai", __name__, url_prefix="/api/ai")
assessment_bp = Blueprint("assessment", __name__, url_prefix="/api/assessment")
reports_bp = Blueprint("reports", __name__, url_prefix="/api/reports")


@ai_bp.route("/statistics", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def ai_statistics():
    pipeline = current_app.extensions["telemetry_pipeline"]
    mode = (request.args.get("mode") or "all").lower()

    ev_q = NetworkEvent.query
    if mode == "live":
        ev_q = ev_q.filter(NetworkEvent.is_synthetic.is_(False))
    elif mode == "demo":
        ev_q = ev_q.filter(NetworkEvent.is_synthetic.is_(True))

    total_samples = ev_q.count()
    anomalous_samples = ev_q.filter(NetworkEvent.is_anomalous.is_(True)).count()
    normal_samples = max(0, total_samples - anomalous_samples)
    anomaly_pct = round((anomalous_samples / total_samples) * 100.0, 2) if total_samples else 0.0

    # Trend over recent time buckets
    recent_events = ev_q.order_by(NetworkEvent.timestamp.desc()).limit(1000).all()
    buckets = defaultdict(lambda: {"time": "", "normal": 0, "anomalous": 0, "avg_score": []})
    for ev in reversed(recent_events):
        k = ev.timestamp.strftime("%H:%M")
        b = buckets[k]
        b["time"] = k
        if ev.is_anomalous:
            b["anomalous"] += 1
        else:
            b["normal"] += 1
        if ev.ml_score is not None:
            b["avg_score"].append(ev.ml_score)

    trends = []
    for k in sorted(buckets.keys()):
        b = buckets[k]
        scores = b.pop("avg_score")
        b["avg_anomaly_score"] = round(sum(scores) / len(scores), 3) if scores else 0.0
        trends.append(b)

    return jsonify(
        {
            "total_analyzed_samples": total_samples,
            "normal_samples": normal_samples,
            "anomalous_samples": anomalous_samples,
            "anomaly_percentage": anomaly_pct,
            "detection_trends": trends,
            "model": pipeline.ml_engine.get_status(),
        }
    )


@ai_bp.route("/analyze", methods=["POST"])
@role_required("admin", "analyst")
def ai_analyze():
    pipeline = current_app.extensions["telemetry_pipeline"]
    data = request.get_json(silent=True) or {}
    action = (data.get("action") or "predict").lower()

    if action == "retrain":
        if g.current_user.role != "admin":
            log_access_denied(g.current_user, ("admin",))
            return (
                jsonify(
                    {
                        "error": "Forbidden: only Administrators can retrain or modify the ML model.",
                        "required_roles": ["admin"],
                        "current_role": g.current_user.role,
                    }
                ),
                403,
            )
        settings = get_runtime_settings()
        contamination = float(data.get("contamination", settings.get("ml_contamination", 0.08)))
        events = [e.to_dict() for e in NetworkEvent.query.order_by(NetworkEvent.timestamp.desc()).limit(800).all()]
        metrics = pipeline.ml_engine.train_from_events(events, contamination=contamination)
        record_audit(
            action="ML_MODEL_RETRAINED",
            resource_type="ml_model",
            resource_id="isolation_forest",
            status_code=200,
            details=f"Source={pipeline.ml_engine.training_source}",
        )
        return jsonify({"message": "Isolation Forest model retrained.", "model": pipeline.ml_engine.get_status(), "metrics": metrics})

    # Predict on provided events or latest captured events
    submitted_events = data.get("events")
    if isinstance(submitted_events, list) and submitted_events:
        target_events = submitted_events
    else:
        target_events = [
            e.to_dict()
            for e in NetworkEvent.query.order_by(NetworkEvent.timestamp.desc()).limit(300).all()
        ]

    predictions = pipeline.ml_engine.predict_events(target_events)
    return jsonify(
        {
            "analyzed_groups": len(predictions),
            "anomalous_groups": sum(1 for p in predictions if p["is_anomalous"]),
            "predictions": predictions,
            "disclaimer": "Unsupervised Isolation Forest output identifies statistical anomalies only, not confirmed cyberattacks.",
        }
    )


@assessment_bp.route("/run", methods=["POST"])
@role_required("admin", "analyst")
def run_assessment():
    data = request.get_json(silent=True) or {}
    target_url = (data.get("target_url") or "").strip()
    use_zap = bool(data.get("use_zap", False))

    if not target_url:
        return jsonify({"error": "target_url is required."}), 400

    settings = get_runtime_settings()
    try:
        result = run_authorized_passive_assessment(
            target_url=target_url,
            authorized_web_targets=settings.get("authorized_web_targets", []),
            zap_api_url=current_app.config.get("ZAP_API_URL", ""),
            zap_api_key=current_app.config.get("ZAP_API_KEY", ""),
            use_zap=use_zap,
        )
    except PermissionError as exc:
        record_audit(
            action="ASSESSMENT_BLOCKED_UNAUTHORIZED",
            resource_type="security_assessment",
            resource_id=target_url,
            status_code=403,
            details=str(exc),
        )
        return jsonify({"error": str(exc)}), 403

    findings = result["findings"]
    sev_counts = Counter(f["severity"] for f in findings)
    assessment = SecurityAssessment(
        target_url=target_url,
        assessment_type="ZAP_AND_PASSIVE" if result["zap_status"].get("connected") else "PASSIVE_WEB",
        status="COMPLETED",
        started_by=g.current_user.username,
        total_findings=len(findings),
        critical_count=sev_counts.get("Critical", 0),
        high_count=sev_counts.get("High", 0),
        medium_count=sev_counts.get("Medium", 0),
        low_count=sev_counts.get("Low", 0),
        info_count=sev_counts.get("Info", 0),
        summary_json=json.dumps(
            {
                "http_status": result["http_status"],
                "zap_status": result["zap_status"],
            }
        ),
        completed_at=utcnow(),
    )
    db.session.add(assessment)
    db.session.flush()

    for f in findings:
        db.session.add(
            AssessmentFinding(
                assessment_id=assessment.id,
                title=f["title"],
                target=f["target"],
                severity=f["severity"],
                evidence=f["evidence"],
                owasp_category=f["owasp_category"],
                remediation=f["remediation"],
                source_tool=f["source_tool"],
                cwe_id=f.get("cwe_id"),
                timestamp=f["timestamp"],
            )
        )

    db.session.commit()
    record_audit(
        action="SECURITY_ASSESSMENT_RUN",
        resource_type="security_assessment",
        resource_id=assessment.assessment_uid,
        status_code=200,
        details=f"Target={target_url}, findings={len(findings)}",
    )
    return jsonify({"assessment": assessment.to_dict(include_findings=True)})


@assessment_bp.route("/import-burp", methods=["POST"])
@role_required("admin", "analyst")
def import_burp():
    data = request.get_json(silent=True) or {}
    target_url = (data.get("target_url") or "Authorized Lab App").strip()
    content_format = (data.get("format") or "json").strip().lower()
    raw_content = data.get("content") or ""

    if not raw_content:
        return jsonify({"error": "Burp Suite JSON or XML content is required."}), 400
    if content_format not in ("json", "xml"):
        return jsonify({"error": "format must be 'json' or 'xml'."}), 400

    try:
        findings = parse_burp_findings(raw_content, content_format=content_format)
    except Exception as exc:
        return jsonify({"error": f"Failed to parse Burp Suite export: {exc}"}), 400

    sev_counts = Counter(f["severity"] for f in findings)
    assessment = SecurityAssessment(
        target_url=target_url,
        assessment_type="BURP_IMPORT",
        status="COMPLETED",
        started_by=g.current_user.username,
        total_findings=len(findings),
        critical_count=sev_counts.get("Critical", 0),
        high_count=sev_counts.get("High", 0),
        medium_count=sev_counts.get("Medium", 0),
        low_count=sev_counts.get("Low", 0),
        info_count=sev_counts.get("Info", 0),
        summary_json=json.dumps({"imported_format": content_format}),
        completed_at=utcnow(),
    )
    db.session.add(assessment)
    db.session.flush()

    for f in findings:
        db.session.add(
            AssessmentFinding(
                assessment_id=assessment.id,
                title=f["title"],
                target=f["target"],
                severity=f["severity"],
                evidence=f["evidence"],
                owasp_category=f["owasp_category"],
                remediation=f["remediation"],
                source_tool="Burp-Suite",
                cwe_id=f.get("cwe_id"),
                timestamp=f["timestamp"],
            )
        )

    db.session.commit()
    record_audit(
        action="BURP_FINDINGS_IMPORTED",
        resource_type="security_assessment",
        resource_id=assessment.assessment_uid,
        status_code=201,
        details=f"Imported {len(findings)} Burp findings",
    )
    return jsonify({"assessment": assessment.to_dict(include_findings=True)}), 201


@assessment_bp.route("/results", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def get_assessment_results():
    settings = get_runtime_settings()
    assessments = SecurityAssessment.query.order_by(SecurityAssessment.created_at.desc()).limit(30).all()
    return jsonify(
        {
            "authorized_web_targets": settings.get("authorized_web_targets", []),
            "assessments": [a.to_dict(include_findings=True) for a in assessments],
        }
    )


@reports_bp.route("", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def list_reports():
    reports = ReportRecord.query.order_by(ReportRecord.created_at.desc()).limit(50).all()
    return jsonify({"reports": [r.to_dict() for r in reports]})


@reports_bp.route("/generate", methods=["POST"])
@role_required("admin", "analyst")
def generate_report():
    data = request.get_json(silent=True) or {}
    period_hours = min(720, max(1, int(data.get("period_hours", 24))))
    mode_scope = (data.get("mode_scope") or "ALL").upper()
    if mode_scope not in ("ALL", "LIVE", "DEMO"):
        mode_scope = "ALL"

    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=period_hours)

    ev_q = NetworkEvent.query.filter(NetworkEvent.timestamp >= since)
    al_q = ThreatAlert.query.filter(ThreatAlert.timestamp >= since)
    inc_q = Incident.query.filter(Incident.detected_at >= since)

    if mode_scope == "LIVE":
        ev_q = ev_q.filter(NetworkEvent.is_synthetic.is_(False))
        al_q = al_q.filter(ThreatAlert.is_synthetic.is_(False))
        inc_q = inc_q.filter(Incident.is_synthetic.is_(False))
    elif mode_scope == "DEMO":
        ev_q = ev_q.filter(NetworkEvent.is_synthetic.is_(True))
        al_q = al_q.filter(ThreatAlert.is_synthetic.is_(True))
        inc_q = inc_q.filter(Incident.is_synthetic.is_(True))

    events = ev_q.all()
    alerts = al_q.order_by(ThreatAlert.timestamp.desc()).all()
    incidents = inc_q.order_by(Incident.detected_at.desc()).all()

    # Summarize suspicious IPs
    ip_groups = defaultdict(lambda: {"alert_count": 0, "max_risk_score": 0, "categories": set()})
    for al in alerts:
        g_ip = ip_groups[al.src_ip]
        g_ip["alert_count"] += 1
        g_ip["max_risk_score"] = max(g_ip["max_risk_score"], al.risk_score)
        g_ip["categories"].add(al.category)

    top_suspicious_ips = sorted(
        [
            {
                "src_ip": ip,
                "alert_count": info["alert_count"],
                "max_risk_score": info["max_risk_score"],
                "categories": sorted(info["categories"]),
            }
            for ip, info in ip_groups.items()
        ],
        key=lambda x: (x["max_risk_score"], x["alert_count"]),
        reverse=True,
    )

    summary_stats = {
        "total_packets": len(events),
        "unique_src_ips": len({e.src_ip for e in events}),
        "total_dns_requests": sum(1 for e in events if e.protocol == "DNS" or e.dns_query),
        "anomalous_events": sum(1 for e in events if e.is_anomalous),
        "total_alerts": len(alerts),
        "total_incidents": len(incidents),
        "critical_incidents": sum(1 for i in incidents if i.severity == "Critical"),
    }

    report_row = ReportRecord(
        title=f"NetSentinel Security Report ({mode_scope}, {period_hours}h)",
        generated_by=g.current_user.username,
        mode_scope=mode_scope,
        file_path="",
        period_hours=period_hours,
    )
    db.session.add(report_row)
    db.session.flush()

    reports_dir = current_app.config["REPORTS_PATH"]
    file_path = os.path.join(reports_dir, f"{report_row.report_uid}.pdf")
    size_bytes = generate_security_pdf(
        output_path=file_path,
        report_uid=report_row.report_uid,
        generated_by=g.current_user.username,
        mode_scope=mode_scope,
        period_hours=period_hours,
        summary_stats=summary_stats,
        top_suspicious_ips=top_suspicious_ips,
        incidents=[i.to_dict() for i in incidents],
        alerts=[a.to_dict() for a in alerts],
    )

    report_row.file_path = file_path
    report_row.file_size_bytes = size_bytes
    db.session.commit()

    record_audit(
        action="PDF_REPORT_GENERATED",
        resource_type="report",
        resource_id=report_row.report_uid,
        status_code=201,
        details=f"Scope={mode_scope}, size={size_bytes}B",
    )
    return jsonify({"report": report_row.to_dict()}), 201


@reports_bp.route("/<report_uid>/download", methods=["GET"])
@role_required("admin", "analyst", "viewer")
def download_report(report_uid: str):
    report = ReportRecord.query.filter_by(report_uid=report_uid).first()
    if not report or not os.path.exists(report.file_path):
        return jsonify({"error": "Report PDF not found."}), 404

    record_audit(
        action="PDF_REPORT_DOWNLOADED",
        resource_type="report",
        resource_id=report.report_uid,
        status_code=200,
    )
    return send_file(
        report.file_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{report.report_uid}.pdf",
    )
