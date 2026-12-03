"""Runtime settings service backed by SQLite AppSetting."""

import copy
import json
from flask import current_app
from ..models import AppSetting, db


SETTINGS_KEY = "detection_and_scope_settings"


def get_runtime_settings() -> dict:
    """Return merged runtime settings (DB overrides over Config defaults)."""
    defaults = copy.deepcopy(current_app.config["DEFAULT_DETECTION_SETTINGS"])
    row = db.session.get(AppSetting, SETTINGS_KEY)
    if not row:
        return defaults
    try:
        stored = json.loads(row.value_json)
        if isinstance(stored, dict):
            for k, v in stored.items():
                if k == "risk_weights" and isinstance(v, dict):
                    defaults["risk_weights"].update(v)
                else:
                    defaults[k] = v
    except Exception:
        pass
    return defaults


def update_runtime_settings(patch: dict) -> dict:
    """Validate and persist updated runtime settings into SQLite."""
    current = get_runtime_settings()

    int_bounds = {
        "port_scan_port_threshold": (3, 500),
        "port_scan_window_seconds": (5, 600),
        "traffic_flood_packet_threshold": (20, 10000),
        "traffic_flood_window_seconds": (2, 300),
        "dns_anomaly_query_threshold": (5, 1000),
        "dns_anomaly_window_seconds": (5, 600),
        "connection_flood_threshold": (10, 5000),
        "connection_flood_window_seconds": (5, 300),
        "alert_cooldown_seconds": (5, 600),
        "incident_correlation_window_seconds": (30, 3600),
    }
    for key, (low, high) in int_bounds.items():
        if key in patch:
            val = int(patch[key])
            if not (low <= val <= high):
                raise ValueError(f"{key} must be between {low} and {high}.")
            current[key] = val

    if "ml_contamination" in patch:
        cont = float(patch["ml_contamination"])
        if not (0.01 <= cont <= 0.45):
            raise ValueError("ml_contamination must be between 0.01 and 0.45.")
        current["ml_contamination"] = cont

    for list_key in ("authorized_interfaces", "authorized_lab_targets", "authorized_web_targets"):
        if list_key in patch:
            raw = patch[list_key]
            if isinstance(raw, str):
                items = [x.strip() for x in raw.split(",") if x.strip()]
            elif isinstance(raw, list):
                items = [str(x).strip() for x in raw if str(x).strip()]
            else:
                raise ValueError(f"{list_key} must be a list or comma-separated string.")
            current[list_key] = items

    if "risk_weights" in patch and isinstance(patch["risk_weights"], dict):
        for wk, wv in patch["risk_weights"].items():
            if wk in current["risk_weights"]:
                val = float(wv)
                if not (0.0 <= val <= 1.0):
                    raise ValueError(f"Weight {wk} must be between 0.0 and 1.0.")
                current["risk_weights"][wk] = val

    row = db.session.get(AppSetting, SETTINGS_KEY)
    if not row:
        row = AppSetting(key=SETTINGS_KEY, value_json=json.dumps(current))
        db.session.add(row)
    else:
        row.value_json = json.dumps(current)
    db.session.commit()
    return current
