"""Unit & DB tests for SQLAlchemy models, password hashing, RBAC, and validators."""

from app.models import Incident, NetworkEvent, ThreatAlert, User, db
from app.security.validators import (
    is_target_in_authorized_lab,
    is_web_target_authorized,
    validate_bpf_filter,
)


def test_user_password_hashing_and_persistence(app):
    with app.app_context():
        u = User(username="soc_tester", email="tester@netsentinel.local", role="viewer")
        u.set_password("StrongPass@2026")
        db.session.add(u)
        db.session.commit()

        fetched = User.query.filter_by(username="soc_tester").first()
        assert fetched is not None
        assert fetched.password_hash != "StrongPass@2026"
        assert fetched.check_password("StrongPass@2026") is True
        assert fetched.check_password("wrong") is False


def test_authorized_scope_validators():
    lab = ["127.0.0.1", "192.168.1.0/24"]
    assert is_target_in_authorized_lab("127.0.0.1", lab) is True
    assert is_target_in_authorized_lab("192.168.1.50", lab) is True
    assert is_target_in_authorized_lab("8.8.8.8", lab) is False

    web_allowed = ["http://127.0.0.1:5050", "http://localhost:5173"]
    ok, _ = is_web_target_authorized("http://127.0.0.1:5050/api/health", web_allowed)
    assert ok is True
    bad, _ = is_web_target_authorized("https://example.com/login", web_allowed)
    assert bad is False

    assert validate_bpf_filter("tcp port 80") == "tcp port 80"


def test_model_relationships_persist(app):
    with app.app_context():
        inc = Incident(
            title="Test Scan Incident",
            category="PORT_SCAN",
            severity="High",
            status="Detected",
            src_ip="192.168.1.99",
            risk_score=72,
        )
        db.session.add(inc)
        db.session.flush()

        alert = ThreatAlert(
            incident_id=inc.id,
            src_ip="192.168.1.99",
            dst_ip="192.168.1.10",
            protocol="TCP",
            category="PORT_SCAN",
            title="Port Scan",
            severity="High",
            risk_score=72,
            explanation="Detected 12 ports.",
        )
        ev = NetworkEvent(
            src_ip="192.168.1.99",
            dst_ip="192.168.1.10",
            src_port=51234,
            dst_port=22,
            protocol="TCP",
            packet_size=64,
        )
        db.session.add_all([alert, ev])
        db.session.commit()

        assert inc.alerts.count() == 1
        assert NetworkEvent.query.count() == 1
