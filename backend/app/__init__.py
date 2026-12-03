"""Flask Application Factory, Socket.IO Integration, and DB Initialization."""

import logging

from flask import Flask, jsonify
from flask_cors import CORS
from flask_socketio import SocketIO
from sqlalchemy import inspect, text

from .api.ai_assessment_report_routes import ai_bp, assessment_bp, reports_bp
from .api.auth_routes import auth_bp
from .api.dashboard_routes import dashboard_bp
from .api.network_routes import network_bp
from .api.security_settings_routes import security_bp
from .api.threat_incident_routes import incidents_bp, threats_bp
from .api.user_routes import users_bp
from .config.logging_config import setup_logging
from .config.settings import Config
from .models import User, db
from .security.auth import apply_security_headers, limiter
from .services.pipeline import TelemetryPipeline

socketio = SocketIO(cors_allowed_origins="*", async_mode="threading")


def _ensure_user_columns() -> None:
    """Safely add new User auth/lockout columns when upgrading an existing SQLite DB."""
    inspector = inspect(db.engine)
    if "users" not in inspector.get_table_names():
        return
    existing = {col["name"] for col in inspector.get_columns("users")}
    migrations = []
    if "token_version" not in existing:
        migrations.append("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1")
    if "failed_login_attempts" not in existing:
        migrations.append("ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0")
    if "locked_until" not in existing:
        migrations.append("ALTER TABLE users ADD COLUMN locked_until DATETIME")
    for stmt in migrations:
        db.session.execute(text(stmt))
    if migrations:
        db.session.commit()


def _seed_default_users(app: Flask) -> None:
    """Create initial admin and analyst accounts if the database has no users yet."""
    if User.query.count() > 0:
        return

    admin = User(
        username=app.config["ADMIN_USERNAME"],
        email="admin@netsentinel.local",
        role="admin",
        full_name="SOC Administrator",
    )
    admin.set_password(app.config["ADMIN_PASSWORD"])

    analyst = User(
        username=app.config["ANALYST_USERNAME"],
        email="analyst@netsentinel.local",
        role="analyst",
        full_name="Tier-2 SOC Analyst",
    )
    analyst.set_password(app.config["ANALYST_PASSWORD"])

    db.session.add_all([admin, analyst])
    db.session.commit()


def create_app(config_class=Config, start_worker: bool = True) -> Flask:
    """Construct and configure the NetSentinel Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    setup_logging(app.config["LOG_FILE"], app.config["LOG_LEVEL"])
    logger = logging.getLogger("netsentinel.app")

    # CORS strictly scoped to configured frontend origins
    CORS(
        app,
        resources={r"/api/*": {"origins": app.config["CORS_ORIGINS"]}},
        supports_credentials=True,
    )

    db.init_app(app)
    limiter.init_app(app)
    socketio.init_app(app, cors_allowed_origins=app.config["CORS_ORIGINS"])

    app.after_request(apply_security_headers)

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(network_bp)
    app.register_blueprint(threats_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(ai_bp)
    app.register_blueprint(assessment_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(security_bp)
    app.register_blueprint(users_bp)

    # Safe error handlers (never leak internal stack traces)
    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({"error": "Requested resource was not found."}), 404

    @app.errorhandler(429)
    def ratelimit_exceeded(_err):
        return jsonify({"error": "Rate limit exceeded. Please slow down requests."}), 429

    @app.errorhandler(500)
    def internal_error(_err):
        logger.exception("Unhandled internal error")
        return jsonify({"error": "An internal server error occurred."}), 500

    with app.app_context():
        db.create_all()
        _ensure_user_columns()
        _seed_default_users(app)

    pipeline = TelemetryPipeline(app=app, socketio=socketio)
    if start_worker:
        pipeline.start_worker()

    app.extensions["telemetry_pipeline"] = pipeline
    app.extensions["socketio"] = socketio

    return app
