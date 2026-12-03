"""SQLAlchemy ORM models for NetSentinel."""

from datetime import datetime, timezone
import json
import uuid
from werkzeug.security import generate_password_hash, check_password_hash

from .database import db


def utcnow() -> datetime:
    """Return timezone-naive UTC datetime compatible with SQLite."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(24), nullable=False, default="analyst")  # admin, analyst, viewer
    full_name = db.Column(db.String(120), nullable=False, default="SOC User")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    token_version = db.Column(db.Integer, nullable=False, default=1)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    last_login_at = db.Column(db.DateTime, nullable=True)

    def set_password(self, password: str) -> None:
        if not password or len(password) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "full_name": self.full_name,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() + "Z" if self.created_at else None,
            "last_login_at": self.last_login_at.isoformat() + "Z" if self.last_login_at else None,
        }


class MonitoringSession(db.Model):
    __tablename__ = "monitoring_sessions"

    id = db.Column(db.Integer, primary_key=True)
    session_uid = db.Column(db.String(32), unique=True, nullable=False, default=lambda: _uid("SES"))
    interface_name = db.Column(db.String(64), nullable=False)
    mode = db.Column(db.String(16), nullable=False, default="LIVE")  # LIVE | DEMO
    status = db.Column(db.String(24), nullable=False, default="RUNNING")  # RUNNING | STOPPED | ERROR
    started_by = db.Column(db.String(64), nullable=False)
    started_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    stopped_at = db.Column(db.DateTime, nullable=True)
    packets_captured = db.Column(db.Integer, nullable=False, default=0)
    alerts_generated = db.Column(db.Integer, nullable=False, default=0)
    bpf_filter = db.Column(db.String(128), nullable=True)
    error_message = db.Column(db.Text, nullable=True)

    events = db.relationship("NetworkEvent", backref="session", lazy="dynamic")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "session_uid": self.session_uid,
            "interface_name": self.interface_name,
            "mode": self.mode,
            "status": self.status,
            "started_by": self.started_by,
            "started_at": self.started_at.isoformat() + "Z" if self.started_at else None,
            "stopped_at": self.stopped_at.isoformat() + "Z" if self.stopped_at else None,
            "packets_captured": self.packets_captured,
            "alerts_generated": self.alerts_generated,
            "bpf_filter": self.bpf_filter,
            "error_message": self.error_message,
        }


class NetworkEvent(db.Model):
    __tablename__ = "network_events"

    id = db.Column(db.Integer, primary_key=True)
    event_uid = db.Column(db.String(32), unique=True, nullable=False, default=lambda: _uid("EVT"))
    session_id = db.Column(db.Integer, db.ForeignKey("monitoring_sessions.id"), nullable=True, index=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    src_ip = db.Column(db.String(64), nullable=False, index=True)
    dst_ip = db.Column(db.String(64), nullable=False, index=True)
    src_port = db.Column(db.Integer, nullable=True)
    dst_port = db.Column(db.Integer, nullable=True, index=True)
    protocol = db.Column(db.String(16), nullable=False, index=True)
    packet_size = db.Column(db.Integer, nullable=False, default=0)
    tcp_flags = db.Column(db.String(32), nullable=True)
    dns_query = db.Column(db.String(255), nullable=True, index=True)
    dns_qtype = db.Column(db.String(16), nullable=True)
    http_method = db.Column(db.String(16), nullable=True)
    http_host = db.Column(db.String(255), nullable=True)
    tls_sni = db.Column(db.String(255), nullable=True)
    interface_name = db.Column(db.String(64), nullable=True)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False, index=True)
    is_anomalous = db.Column(db.Boolean, nullable=False, default=False, index=True)
    ml_score = db.Column(db.Float, nullable=True)
    ml_label = db.Column(db.String(16), nullable=True)  # NORMAL | ANOMALOUS

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "event_uid": self.event_uid,
            "session_id": self.session_id,
            "timestamp": self.timestamp.isoformat() + "Z" if self.timestamp else None,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "packet_size": self.packet_size,
            "tcp_flags": self.tcp_flags,
            "dns_query": self.dns_query,
            "dns_qtype": self.dns_qtype,
            "http_method": self.http_method,
            "http_host": self.http_host,
            "tls_sni": self.tls_sni,
            "interface_name": self.interface_name,
            "is_synthetic": self.is_synthetic,
            "is_anomalous": self.is_anomalous,
            "ml_score": self.ml_score,
            "ml_label": self.ml_label,
        }


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.Integer, primary_key=True)
    incident_uid = db.Column(db.String(32), unique=True, nullable=False, default=lambda: _uid("INC"))
    title = db.Column(db.String(200), nullable=False)
    category = db.Column(db.String(64), nullable=False, index=True)
    severity = db.Column(db.String(16), nullable=False, index=True)  # Low, Medium, High, Critical
    status = db.Column(db.String(24), nullable=False, default="Detected", index=True)
    src_ip = db.Column(db.String(64), nullable=False, index=True)
    dst_ip = db.Column(db.String(64), nullable=True)
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    alert_count = db.Column(db.Integer, nullable=False, default=1)
    evidence_json = db.Column(db.Text, nullable=False, default="{}")
    recommended_actions_json = db.Column(db.Text, nullable=False, default="[]")
    timeline_json = db.Column(db.Text, nullable=False, default="[]")
    assigned_to = db.Column(db.String(64), nullable=True)
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False, index=True)
    detected_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)
    resolved_at = db.Column(db.DateTime, nullable=True)

    alerts = db.relationship("ThreatAlert", backref="incident", lazy="dynamic")
    notes = db.relationship("IncidentNote", backref="incident", lazy="dynamic", cascade="all, delete-orphan")
    history = db.relationship("IncidentHistory", backref="incident", lazy="dynamic", cascade="all, delete-orphan")

    def to_dict(self, include_relations: bool = False) -> dict:
        data = {
            "id": self.id,
            "incident_uid": self.incident_uid,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "status": self.status,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "risk_score": self.risk_score,
            "alert_count": self.alert_count,
            "evidence": json.loads(self.evidence_json or "{}"),
            "recommended_actions": json.loads(self.recommended_actions_json or "[]"),
            "timeline": json.loads(self.timeline_json or "[]"),
            "assigned_to": self.assigned_to,
            "is_synthetic": self.is_synthetic,
            "detected_at": self.detected_at.isoformat() + "Z" if self.detected_at else None,
            "updated_at": self.updated_at.isoformat() + "Z" if self.updated_at else None,
            "resolved_at": self.resolved_at.isoformat() + "Z" if self.resolved_at else None,
        }
        if include_relations:
            data["related_alerts"] = [a.to_dict() for a in self.alerts.order_by(ThreatAlert.timestamp.desc()).all()]
            data["notes"] = [n.to_dict() for n in self.notes.order_by(IncidentNote.created_at.desc()).all()]
            data["status_history"] = [h.to_dict() for h in self.history.order_by(IncidentHistory.created_at.desc()).all()]
        return data


class ThreatAlert(db.Model):
    __tablename__ = "threat_alerts"

    id = db.Column(db.Integer, primary_key=True)
    alert_uid = db.Column(db.String(32), unique=True, nullable=False, default=lambda: _uid("ALT"))
    session_id = db.Column(db.Integer, db.ForeignKey("monitoring_sessions.id"), nullable=True, index=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id"), nullable=True, index=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    src_ip = db.Column(db.String(64), nullable=False, index=True)
    dst_ip = db.Column(db.String(64), nullable=True, index=True)
    protocol = db.Column(db.String(16), nullable=False, default="TCP")
    category = db.Column(db.String(48), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    evidence_json = db.Column(db.Text, nullable=False, default="{}")
    severity = db.Column(db.String(16), nullable=False, index=True)  # Low, Medium, High, Critical
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    risk_factors_json = db.Column(db.Text, nullable=False, default="{}")
    explanation = db.Column(db.Text, nullable=False)
    ml_anomaly_score = db.Column(db.Float, nullable=True)
    status = db.Column(db.String(24), nullable=False, default="OPEN")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "alert_uid": self.alert_uid,
            "session_id": self.session_id,
            "incident_id": self.incident_id,
            "timestamp": self.timestamp.isoformat() + "Z" if self.timestamp else None,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol,
            "category": self.category,
            "title": self.title,
            "evidence": json.loads(self.evidence_json or "{}"),
            "severity": self.severity,
            "risk_score": self.risk_score,
            "risk_factors": json.loads(self.risk_factors_json or "{}"),
            "explanation": self.explanation,
            "ml_anomaly_score": self.ml_anomaly_score,
            "status": self.status,
            "is_synthetic": self.is_synthetic,
        }


class IncidentNote(db.Model):
    __tablename__ = "incident_notes"

    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id"), nullable=False, index=True)
    author_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    author_username = db.Column(db.String(64), nullable=False)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "content": self.content,
            "created_at": self.created_at.isoformat() + "Z" if self.created_at else None,
        }


class IncidentHistory(db.Model):
    __tablename__ = "incident_history"

    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id"), nullable=False, index=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    actor_username = db.Column(db.String(64), nullable=False)
    action = db.Column(db.String(64), nullable=False)
    old_status = db.Column(db.String(24), nullable=True)
    new_status = db.Column(db.String(24), nullable=True)
    details = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "actor_username": self.actor_username,
            "action": self.action,
            "old_status": self.old_status,
            "new_status": self.new_status,
            "details": self.details,
            "created_at": self.created_at.isoformat() + "Z" if self.created_at else None,
        }


class NetworkAsset(db.Model):
    __tablename__ = "network_assets"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(64), unique=True, nullable=False, index=True)
    hostname = db.Column(db.String(128), nullable=True)
    mac_address = db.Column(db.String(32), nullable=True)
    os_guess = db.Column(db.String(128), nullable=True)
    open_ports_json = db.Column(db.Text, nullable=False, default="[]")
    services_json = db.Column(db.Text, nullable=False, default="[]")
    status = db.Column(db.String(16), nullable=False, default="UP")
    discovery_method = db.Column(db.String(24), nullable=False, default="NMAP")
    is_authorized_target = db.Column(db.Boolean, nullable=False, default=True)
    first_seen = db.Column(db.DateTime, nullable=False, default=utcnow)
    last_seen = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "mac_address": self.mac_address,
            "os_guess": self.os_guess,
            "open_ports": json.loads(self.open_ports_json or "[]"),
            "services": json.loads(self.services_json or "[]"),
            "status": self.status,
            "discovery_method": self.discovery_method,
            "is_authorized_target": self.is_authorized_target,
            "first_seen": self.first_seen.isoformat() + "Z" if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() + "Z" if self.last_seen else None,
        }


class SecurityAssessment(db.Model):
    __tablename__ = "security_assessments"

    id = db.Column(db.Integer, primary_key=True)
    assessment_uid = db.Column(db.String(32), unique=True, nullable=False, default=lambda: _uid("VAPT"))
    target_url = db.Column(db.String(255), nullable=False, index=True)
    assessment_type = db.Column(db.String(32), nullable=False, default="PASSIVE_WEB")
    status = db.Column(db.String(24), nullable=False, default="COMPLETED")
    started_by = db.Column(db.String(64), nullable=False)
    total_findings = db.Column(db.Integer, nullable=False, default=0)
    critical_count = db.Column(db.Integer, nullable=False, default=0)
    high_count = db.Column(db.Integer, nullable=False, default=0)
    medium_count = db.Column(db.Integer, nullable=False, default=0)
    low_count = db.Column(db.Integer, nullable=False, default=0)
    info_count = db.Column(db.Integer, nullable=False, default=0)
    summary_json = db.Column(db.Text, nullable=False, default="{}")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    completed_at = db.Column(db.DateTime, nullable=True)

    findings = db.relationship("AssessmentFinding", backref="assessment", lazy="dynamic", cascade="all, delete-orphan")

    def to_dict(self, include_findings: bool = True) -> dict:
        data = {
            "id": self.id,
            "assessment_uid": self.assessment_uid,
            "target_url": self.target_url,
            "assessment_type": self.assessment_type,
            "status": self.status,
            "started_by": self.started_by,
            "total_findings": self.total_findings,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "info_count": self.info_count,
            "summary": json.loads(self.summary_json or "{}"),
            "created_at": self.created_at.isoformat() + "Z" if self.created_at else None,
            "completed_at": self.completed_at.isoformat() + "Z" if self.completed_at else None,
        }
        if include_findings:
            data["findings"] = [f.to_dict() for f in self.findings.order_by(AssessmentFinding.id.asc()).all()]
        return data


class AssessmentFinding(db.Model):
    __tablename__ = "assessment_findings"

    id = db.Column(db.Integer, primary_key=True)
    assessment_id = db.Column(db.Integer, db.ForeignKey("security_assessments.id"), nullable=False, index=True)
    finding_uid = db.Column(db.String(32), unique=True, nullable=False, default=lambda: _uid("FND"))
    title = db.Column(db.String(200), nullable=False)
    target = db.Column(db.String(255), nullable=False)
    severity = db.Column(db.String(16), nullable=False, index=True)
    evidence = db.Column(db.Text, nullable=False)
    owasp_category = db.Column(db.String(120), nullable=False)
    remediation = db.Column(db.Text, nullable=False)
    source_tool = db.Column(db.String(48), nullable=False, default="NetSentinel-HTTP")
    cwe_id = db.Column(db.String(32), nullable=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "assessment_id": self.assessment_id,
            "finding_uid": self.finding_uid,
            "title": self.title,
            "target": self.target,
            "severity": self.severity,
            "evidence": self.evidence,
            "owasp_category": self.owasp_category,
            "remediation": self.remediation,
            "source_tool": self.source_tool,
            "cwe_id": self.cwe_id,
            "timestamp": self.timestamp.isoformat() + "Z" if self.timestamp else None,
        }


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    username = db.Column(db.String(64), nullable=False, default="anonymous")
    action = db.Column(db.String(64), nullable=False, index=True)
    resource_type = db.Column(db.String(48), nullable=True)
    resource_id = db.Column(db.String(64), nullable=True)
    method = db.Column(db.String(16), nullable=True)
    endpoint = db.Column(db.String(128), nullable=True)
    ip_address = db.Column(db.String(64), nullable=True)
    status_code = db.Column(db.Integer, nullable=True)
    details = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "username": self.username,
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "method": self.method,
            "endpoint": self.endpoint,
            "ip_address": self.ip_address,
            "status_code": self.status_code,
            "details": self.details,
            "created_at": self.created_at.isoformat() + "Z" if self.created_at else None,
        }


class AppSetting(db.Model):
    __tablename__ = "app_settings"

    key = db.Column(db.String(64), primary_key=True)
    value_json = db.Column(db.Text, nullable=False)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class ReportRecord(db.Model):
    __tablename__ = "report_records"

    id = db.Column(db.Integer, primary_key=True)
    report_uid = db.Column(db.String(32), unique=True, nullable=False, default=lambda: _uid("RPT"))
    title = db.Column(db.String(200), nullable=False)
    generated_by = db.Column(db.String(64), nullable=False)
    mode_scope = db.Column(db.String(16), nullable=False, default="ALL")  # LIVE | DEMO | ALL
    file_path = db.Column(db.String(255), nullable=False)
    file_size_bytes = db.Column(db.Integer, nullable=False, default=0)
    period_hours = db.Column(db.Integer, nullable=False, default=24)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "report_uid": self.report_uid,
            "title": self.title,
            "generated_by": self.generated_by,
            "mode_scope": self.mode_scope,
            "file_size_bytes": self.file_size_bytes,
            "period_hours": self.period_hours,
            "created_at": self.created_at.isoformat() + "Z" if self.created_at else None,
        }


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    token_hash = db.Column(db.String(128), unique=True, nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    used_at = db.Column(db.DateTime, nullable=True)
    is_used = db.Column(db.Boolean, nullable=False, default=False)
    requested_ip = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    user = db.relationship("User", backref=db.backref("reset_tokens", lazy="dynamic", cascade="all, delete-orphan"))
