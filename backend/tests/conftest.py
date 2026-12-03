"""Pytest fixtures for NetSentinel backend unit and integration tests."""

import os
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from app.config.settings import TestConfig
from app.models import db


@pytest.fixture()
def app(tmp_path):
    class TempTestConfig(TestConfig):
        ML_MODEL_PATH = str(tmp_path / "test_iforest.joblib")
        REPORTS_PATH = str(tmp_path / "reports")
        LOG_FILE = str(tmp_path / "test.log")

    os.makedirs(TempTestConfig.REPORTS_PATH, exist_ok=True)
    application = create_app(TempTestConfig, start_worker=False)
    yield application
    with application.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def auth_headers(client):
    resp = client.post(
        "/api/auth/login",
        json={"username": TestConfig.ADMIN_USERNAME, "password": TestConfig.ADMIN_PASSWORD},
    )
    assert resp.status_code == 200
    token = resp.get_json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
