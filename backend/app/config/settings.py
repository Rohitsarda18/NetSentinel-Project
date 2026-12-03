"""Application configuration and runtime settings for NetSentinel."""

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent.parent  # netsentinel/backend
PROJECT_ROOT = BASE_DIR.parent  # netsentinel/
DATA_DIR = PROJECT_ROOT / "data"
MODELS_DIR = DATA_DIR / "models"
REPORTS_DIR = DATA_DIR / "reports"
SAMPLE_DATA_DIR = DATA_DIR / "sample_data"
LOGS_DIR = PROJECT_ROOT / "logs"

# Ensure required runtime directories exist
for _dir in (DATA_DIR, MODELS_DIR, REPORTS_DIR, SAMPLE_DATA_DIR, LOGS_DIR):
    _dir.mkdir(parents=True, exist_ok=True)

env_path = PROJECT_ROOT / ".env"
if env_path.exists():
    load_dotenv(env_path)


def _split_csv(value: str, default: list[str]) -> list[str]:
    if not value:
        return default
    return [item.strip() for item in value.split(",") if item.strip()]


class Config:
    """Base Flask and NetSentinel configuration."""

    SECRET_KEY = os.getenv("SECRET_KEY", "netsentinel-dev-secret-change-in-prod-9f4a2e")
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "netsentinel-jwt-dev-secret-change-in-prod-7c1b8d")
    JWT_EXPIRY_HOURS = int(os.getenv("JWT_EXPIRY_HOURS", "12"))
    JWT_REMEMBER_DAYS = int(os.getenv("JWT_REMEMBER_DAYS", "7"))
    PASSWORD_RESET_EXPIRY_MINUTES = int(os.getenv("PASSWORD_RESET_EXPIRY_MINUTES", "15"))
    MAX_FAILED_LOGINS = int(os.getenv("MAX_FAILED_LOGINS", "5"))
    ACCOUNT_LOCKOUT_MINUTES = int(os.getenv("ACCOUNT_LOCKOUT_MINUTES", "15"))

    # SMTP Email Delivery Configuration (never hardcode real SMTP credentials)
    SMTP_HOST = os.getenv("SMTP_HOST", "")
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
    SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() in ("1", "true", "yes")
    SMTP_USE_SSL = os.getenv("SMTP_USE_SSL", "false").lower() in ("1", "true", "yes")
    SMTP_FROM_EMAIL = os.getenv("SMTP_FROM_EMAIL", "noreply@netsentinel.local")
    SMTP_FROM_NAME = os.getenv("SMTP_FROM_NAME", "NetSentinel SOC Security")
    FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:5173")

    DEFAULT_DB_PATH = DATA_DIR / "netsentinel.db"
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL", f"sqlite:///{DEFAULT_DB_PATH}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False},
    }

    HOST = os.getenv("HOST", "127.0.0.1")
    PORT = int(os.getenv("PORT", "5050"))
    CORS_ORIGINS = _split_csv(
        os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"),
        ["http://localhost:5173", "http://127.0.0.1:5173"],
    )

    ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "NetSentinel@2026!")
    ANALYST_USERNAME = os.getenv("ANALYST_USERNAME", "analyst")
    ANALYST_PASSWORD = os.getenv("ANALYST_PASSWORD", "Analyst@2026!")

    AUTHORIZED_INTERFACES = _split_csv(
        os.getenv("AUTHORIZED_INTERFACES", "lo0,en0,eth0,wlan0"),
        ["lo0", "en0", "eth0", "wlan0"],
    )
    AUTHORIZED_LAB_TARGETS = _split_csv(
        os.getenv("AUTHORIZED_LAB_TARGETS", "127.0.0.1,localhost,192.168.1.0/24,10.0.0.0/24"),
        ["127.0.0.1", "localhost", "192.168.1.0/24", "10.0.0.0/24"],
    )
    AUTHORIZED_WEB_TARGETS = _split_csv(
        os.getenv(
            "AUTHORIZED_WEB_TARGETS",
            "http://127.0.0.1:5050,http://localhost:5173,http://127.0.0.1:8080,http://localhost:8080",
        ),
        ["http://127.0.0.1:5050", "http://localhost:5173", "http://127.0.0.1:8080", "http://localhost:8080"],
    )

    ZAP_API_URL = os.getenv("ZAP_API_URL", "http://127.0.0.1:8090")
    ZAP_API_KEY = os.getenv("ZAP_API_KEY", "")

    # Default detection thresholds
    DEFAULT_DETECTION_SETTINGS = {
        "port_scan_port_threshold": int(os.getenv("PORT_SCAN_PORT_THRESHOLD", "10")),
        "port_scan_window_seconds": int(os.getenv("PORT_SCAN_WINDOW_SECONDS", "30")),
        "traffic_flood_packet_threshold": int(os.getenv("TRAFFIC_FLOOD_PACKET_THRESHOLD", "150")),
        "traffic_flood_window_seconds": int(os.getenv("TRAFFIC_FLOOD_WINDOW_SECONDS", "10")),
        "dns_anomaly_query_threshold": int(os.getenv("DNS_ANOMALY_QUERY_THRESHOLD", "35")),
        "dns_anomaly_window_seconds": int(os.getenv("DNS_ANOMALY_WINDOW_SECONDS", "30")),
        "connection_flood_threshold": int(os.getenv("CONNECTION_FLOOD_THRESHOLD", "60")),
        "connection_flood_window_seconds": int(os.getenv("CONNECTION_FLOOD_WINDOW_SECONDS", "15")),
        "alert_cooldown_seconds": int(os.getenv("ALERT_COOLDOWN_SECONDS", "30")),
        "incident_correlation_window_seconds": int(os.getenv("INCIDENT_CORRELATION_WINDOW_SECONDS", "300")),
        "ml_contamination": float(os.getenv("ML_CONTAMINATION", "0.08")),
        "risk_weights": {
            "category_base": 0.35,
            "frequency": 0.20,
            "indicators": 0.15,
            "recurrence": 0.10,
            "ml_score": 0.12,
            "confidence": 0.08,
        },
        "authorized_interfaces": AUTHORIZED_INTERFACES,
        "authorized_lab_targets": AUTHORIZED_LAB_TARGETS,
        "authorized_web_targets": AUTHORIZED_WEB_TARGETS,
    }

    ML_MODEL_PATH = str(MODELS_DIR / "isolation_forest.joblib")
    REPORTS_PATH = str(REPORTS_DIR)
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
    LOG_FILE = str(LOGS_DIR / "netsentinel.log")


class TestConfig(Config):
    """Configuration used during automated testing."""

    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    JWT_EXPIRY_HOURS = 1
    RATELIMIT_ENABLED = False
