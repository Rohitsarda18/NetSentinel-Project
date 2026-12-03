# NetSentinel Architecture Overview

## Telemetry & Detection Pipeline

1. **Capture Layer (`app/monitoring/packet_capture.py`)**
   - `PacketCaptureManager` manages either a Scapy background sniffer (`LIVE` mode) or a synthetic event stream (`DEMO` mode) on a dedicated thread.
   - Captured packets pass through `extract_packet_metadata()` to strip payloads and retain header metadata only.

2. **Single-Writer Telemetry Queue (`app/services/pipeline.py`)**
   - `TelemetryPipeline` ingests events via a thread-safe `queue.Queue` and processes mini-batches on a single worker thread inside `app.app_context()`.
   - This prevents SQLite write lock contention during high-rate packet bursts.

3. **ML & Rule-Based Analysis (`app/ml_engine/`, `app/detection/`)**
   - `AnomalyDetectionEngine` aggregates source-IP behavioral windows into 9 numeric features, scales them with `StandardScaler`, and scores them with `IsolationForest`.
   - `ThreatDetectionEngine` evaluates sliding windows for `PORT_SCAN`, `TRAFFIC_ANOMALY`, `DNS_ANOMALY`, and `CONNECTION_FLOOD` with per-(source, category) cooldowns.
   - `risk_scorer.py` computes transparent 0–100 risk scores and prevents double-counting when correlating alerts.

4. **Incident Correlation & Real-Time Streaming (`app/incident_response/`, `Socket.IO`)**
   - `correlate_alert_to_incident()` groups related alerts by `src_ip`, `is_synthetic`, active status, and time window.
   - Events, alerts, and incident updates are broadcast over Flask-SocketIO to connected React SOC clients.
