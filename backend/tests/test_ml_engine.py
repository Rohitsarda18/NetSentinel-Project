"""Unit tests for Scikit-learn Isolation Forest Anomaly Detection Engine."""

from datetime import datetime, timezone

from app.ml_engine.anomaly_detector import AnomalyDetectionEngine, extract_features_from_events


def test_ml_engine_trains_persists_and_predicts(tmp_path):
    model_path = tmp_path / "iforest.joblib"
    engine = AnomalyDetectionEngine(model_path=str(model_path), contamination=0.08)

    assert engine.is_trained is True
    assert model_path.exists()
    assert engine.metrics["accuracy"] > 0.7

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    # Normal host + obvious port-sweep host
    events = [
        {
            "timestamp": now,
            "src_ip": "192.168.1.15",
            "dst_ip": "192.168.1.10",
            "dst_port": 443,
            "protocol": "HTTPS",
            "packet_size": 540,
        }
        for _ in range(8)
    ] + [
        {
            "timestamp": now,
            "src_ip": "192.168.1.222",
            "dst_ip": "192.168.1.10",
            "dst_port": p,
            "protocol": "TCP",
            "packet_size": 64,
        }
        for p in range(1, 55)
    ]

    df, meta = extract_features_from_events(events)
    assert len(df) == 2
    assert len(meta) == 2

    preds = engine.predict_events(events)
    by_ip = {p["src_ip"]: p for p in preds}
    assert by_ip["192.168.1.15"]["label"] == "NORMAL"
    assert by_ip["192.168.1.222"]["label"] == "ANOMALOUS"
    assert "does not confirm a cyberattack" in by_ip["192.168.1.222"]["disclaimer"].lower()

    # Reload from disk
    reloaded = AnomalyDetectionEngine(model_path=str(model_path))
    assert reloaded.is_trained is True
