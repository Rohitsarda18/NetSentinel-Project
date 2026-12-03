"""Real-time Event Pipeline Orchestrator (Capture -> ML -> Rules -> Correlation -> DB -> WebSocket)."""

from collections import deque
from datetime import datetime, timezone
import json
import logging
import queue
import threading
from typing import Any

from ..detection.threat_engine import ThreatDetectionEngine
from ..incident_response.correlator import correlate_alert_to_incident
from ..ml_engine.anomaly_detector import AnomalyDetectionEngine
from ..models import MonitoringSession, NetworkEvent, ThreatAlert, db
from ..monitoring.packet_capture import PacketCaptureManager
from ..services.settings_service import get_runtime_settings

logger = logging.getLogger("netsentinel.pipeline")


class TelemetryPipeline:
    """Thread-safe queue-backed processor linking capture, detection, ML, DB, and Socket.IO."""

    def __init__(self, app, socketio):
        self.app = app
        self.socketio = socketio
        self.threat_engine = ThreatDetectionEngine()
        self.ml_engine = AnomalyDetectionEngine(
            model_path=app.config["ML_MODEL_PATH"],
            contamination=app.config["DEFAULT_DETECTION_SETTINGS"]["ml_contamination"],
        )
        self.capture_manager = PacketCaptureManager(on_event=self.enqueue_event)

        self._queue: queue.Queue = queue.Queue(maxsize=5000)
        self._stop_worker = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._recent_ml_buffer: deque[dict[str, Any]] = deque(maxlen=250)
        self._src_ml_scores: dict[str, tuple[float, bool]] = {}
        self._processed_since_ml = 0

    def start_worker(self) -> None:
        if self._worker_thread and self._worker_thread.is_alive():
            return
        self._stop_worker.clear()
        self._worker_thread = threading.Thread(
            target=self._worker_loop, daemon=True, name="netsentinel-pipeline-worker"
        )
        self._worker_thread.start()

    def stop_worker(self) -> None:
        self.capture_manager.stop()
        self._stop_worker.set()
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)

    def enqueue_event(self, event: dict[str, Any]) -> None:
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            logger.warning("Telemetry queue full; dropping packet metadata sample.")

    def _worker_loop(self) -> None:
        while not self._stop_worker.is_set():
            try:
                first_item = self._queue.get(timeout=0.3)
            except queue.Empty:
                continue

            batch = [first_item]
            while len(batch) < 40:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break

            try:
                self._process_batch(batch)
            except Exception:
                logger.exception("Error processing telemetry batch")

    def process_single_event_sync(self, event: dict[str, Any]) -> dict[str, Any]:
        """Process a single event synchronously (useful for tests & synthetic injection)."""
        return self._process_batch([event])

    def _process_batch(self, batch: list[dict[str, Any]]) -> dict[str, Any]:
        created_events = []
        created_alerts = []
        updated_incidents = []

        with self.app.app_context():
            settings = get_runtime_settings()
            corr_window = int(settings.get("incident_correlation_window_seconds", 300))

            for raw_ev in batch:
                self._recent_ml_buffer.append(raw_ev)
                self._processed_since_ml += 1

            # Periodically score recent window with Isolation Forest
            if self._processed_since_ml >= 15 or len(batch) >= 10:
                self._processed_since_ml = 0
                ml_results = self.ml_engine.predict_events(list(self._recent_ml_buffer))
                for res in ml_results:
                    self._src_ml_scores[res["src_ip"]] = (
                        res["anomaly_score"],
                        res["is_anomalous"],
                    )

            session_counts: dict[int, tuple[int, int]] = {}

            for raw_ev in batch:
                src_ip = raw_ev.get("src_ip") or "0.0.0.0"
                ml_score, is_anom = self._src_ml_scores.get(src_ip, (0.12, False))

                ev_model = NetworkEvent(
                    session_id=raw_ev.get("session_id"),
                    timestamp=raw_ev.get("timestamp") or datetime.now(timezone.utc).replace(tzinfo=None),
                    src_ip=src_ip,
                    dst_ip=raw_ev.get("dst_ip") or "0.0.0.0",
                    src_port=raw_ev.get("src_port"),
                    dst_port=raw_ev.get("dst_port"),
                    protocol=raw_ev.get("protocol") or "OTHER",
                    packet_size=int(raw_ev.get("packet_size") or 0),
                    tcp_flags=raw_ev.get("tcp_flags"),
                    dns_query=raw_ev.get("dns_query"),
                    dns_qtype=raw_ev.get("dns_qtype"),
                    http_method=raw_ev.get("http_method"),
                    http_host=raw_ev.get("http_host"),
                    tls_sni=raw_ev.get("tls_sni"),
                    interface_name=raw_ev.get("interface_name"),
                    is_synthetic=bool(raw_ev.get("is_synthetic", False)),
                    is_anomalous=is_anom,
                    ml_score=ml_score,
                    ml_label="ANOMALOUS" if is_anom else "NORMAL",
                )
                db.session.add(ev_model)
                db.session.flush()
                created_events.append(ev_model.to_dict())

                # Evaluate rule-based threat engine
                alerts = self.threat_engine.evaluate_event(raw_ev, settings, ml_score=ml_score)
                sid = raw_ev.get("session_id")
                if sid:
                    pkts, alts = session_counts.get(sid, (0, 0))
                    session_counts[sid] = (pkts + 1, alts + len(alerts))

                for alert_data in alerts:
                    alert_model = ThreatAlert(
                        session_id=sid,
                        timestamp=alert_data["timestamp"],
                        src_ip=alert_data["src_ip"],
                        dst_ip=alert_data["dst_ip"],
                        protocol=alert_data["protocol"],
                        category=alert_data["category"],
                        title=alert_data["title"],
                        evidence_json=json.dumps(alert_data["evidence"]),
                        severity=alert_data["severity"],
                        risk_score=alert_data["risk_score"],
                        risk_factors_json=json.dumps(alert_data["risk_factors"]),
                        explanation=alert_data["explanation"],
                        ml_anomaly_score=alert_data["ml_anomaly_score"],
                        status="OPEN",
                        is_synthetic=alert_data["is_synthetic"],
                    )
                    db.session.add(alert_model)
                    db.session.flush()

                    incident = correlate_alert_to_incident(
                        alert_model, correlation_window_seconds=corr_window
                    )
                    created_alerts.append(alert_model.to_dict())
                    updated_incidents.append(incident.to_dict())

            # Update MonitoringSession counters
            for sid, (pkt_inc, alert_inc) in session_counts.items():
                sess = db.session.get(MonitoringSession, sid)
                if sess:
                    sess.packets_captured = (sess.packets_captured or 0) + pkt_inc
                    sess.alerts_generated = (sess.alerts_generated or 0) + alert_inc

            db.session.commit()

        # Emit real-time Socket.IO events outside DB session
        if self.socketio:
            if created_events:
                self.socketio.emit("packet_batch", {"events": created_events[-15:]})
            for alert_dict in created_alerts:
                self.socketio.emit("threat_alert", alert_dict)
            for inc_dict in updated_incidents:
                self.socketio.emit("incident_update", inc_dict)
            self.socketio.emit(
                "monitoring_status",
                self.capture_manager.get_status(),
            )

        return {
            "events_saved": len(created_events),
            "alerts_generated": len(created_alerts),
            "incidents_updated": len(updated_incidents),
        }
