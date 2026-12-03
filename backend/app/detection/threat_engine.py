"""Rule-based Network Threat Detection Engine with sliding windows & cooldown."""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import math
import threading
from typing import Any

from .risk_scorer import calculate_risk_score


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)


class ThreatDetectionEngine:
    """Thread-safe stateful sliding-window detection engine.

    Detects:
      A. Port Scan Patterns (multiple destination ports from a source IP)
      B. Traffic Anomaly (packet rate spike vs threshold)
      C. DNS Anomaly (query burst + suspiciously long/high-entropy domains)
      D. Connection Flood Patterns (repeated connection attempts)
    """

    def __init__(self):
        self._lock = threading.Lock()
        # Per-source sliding buffers: (timestamp, dst_ip, dst_port, protocol, size, dns_query)
        self._src_packets: dict[str, deque] = defaultdict(deque)
        self._src_dns: dict[str, deque] = defaultdict(deque)
        self._last_alert_at: dict[tuple[str, str], datetime] = {}
        self._historical_counts: dict[str, int] = defaultdict(int)

    def reset(self) -> None:
        with self._lock:
            self._src_packets.clear()
            self._src_dns.clear()
            self._last_alert_at.clear()
            self._historical_counts.clear()

    def _in_cooldown(
        self, src_ip: str, category: str, now: datetime, cooldown_seconds: int
    ) -> bool:
        key = (src_ip, category)
        last = self._last_alert_at.get(key)
        if last and (now - last).total_seconds() < cooldown_seconds:
            return True
        return False

    def _mark_alerted(self, src_ip: str, category: str, now: datetime) -> None:
        self._last_alert_at[(src_ip, category)] = now
        self._historical_counts[src_ip] += 1

    def evaluate_event(
        self,
        event: dict[str, Any],
        settings: dict[str, Any],
        ml_score: float = 0.0,
    ) -> list[dict[str, Any]]:
        """Evaluate a single packet metadata event and return generated threat alerts."""
        src_ip = event.get("src_ip") or "0.0.0.0"
        dst_ip = event.get("dst_ip") or "0.0.0.0"
        dst_port = event.get("dst_port")
        protocol = event.get("protocol") or "TCP"
        packet_size = int(event.get("packet_size") or 0)
        dns_query = event.get("dns_query")
        is_synthetic = bool(event.get("is_synthetic", False))

        ts = event.get("timestamp")
        if isinstance(ts, str):
            try:
                now = datetime.fromisoformat(ts.replace("Z", ""))
            except ValueError:
                now = datetime.now(timezone.utc).replace(tzinfo=None)
        elif isinstance(ts, datetime):
            now = ts.replace(tzinfo=None) if ts.tzinfo else ts
        else:
            now = datetime.now(timezone.utc).replace(tzinfo=None)

        cooldown = int(settings.get("alert_cooldown_seconds", 30))
        port_thresh = int(settings.get("port_scan_port_threshold", 10))
        port_win = int(settings.get("port_scan_window_seconds", 30))
        traffic_thresh = int(settings.get("traffic_flood_packet_threshold", 150))
        traffic_win = int(settings.get("traffic_flood_window_seconds", 10))
        dns_thresh = int(settings.get("dns_anomaly_query_threshold", 35))
        dns_win = int(settings.get("dns_anomaly_window_seconds", 30))
        conn_thresh = int(settings.get("connection_flood_threshold", 60))
        conn_win = int(settings.get("connection_flood_window_seconds", 15))
        risk_weights = settings.get("risk_weights")

        max_window = max(port_win, traffic_win, dns_win, conn_win, 60)
        alerts: list[dict[str, Any]] = []

        with self._lock:
            pkt_buf = self._src_packets[src_ip]
            pkt_buf.append((now, dst_ip, dst_port, protocol, packet_size))
            cutoff = now - timedelta(seconds=max_window)
            while pkt_buf and pkt_buf[0][0] < cutoff:
                pkt_buf.popleft()

            if dns_query or protocol == "DNS":
                dns_buf = self._src_dns[src_ip]
                dns_buf.append((now, dns_query or ""))
                dns_cutoff = now - timedelta(seconds=max(dns_win, 60))
                while dns_buf and dns_buf[0][0] < dns_cutoff:
                    dns_buf.popleft()

            recurrence = self._historical_counts[src_ip]

            # A. Port Scan Pattern Detection
            ps_cutoff = now - timedelta(seconds=port_win)
            ps_events = [p for p in pkt_buf if p[0] >= ps_cutoff and p[2] is not None]
            unique_ports = sorted({p[2] for p in ps_events})
            if len(unique_ports) >= port_thresh and not self._in_cooldown(
                src_ip, "PORT_SCAN", now, cooldown
            ):
                risk = calculate_risk_score(
                    category="PORT_SCAN",
                    event_frequency=len(ps_events),
                    indicator_count=min(5, 2 + len(unique_ports) // max(1, port_thresh)),
                    historical_recurrence=recurrence,
                    ml_anomaly_score=ml_score,
                    evidence_confidence=0.92,
                    weights=risk_weights,
                )
                self._mark_alerted(src_ip, "PORT_SCAN", now)
                alerts.append(
                    {
                        "timestamp": now,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "protocol": protocol,
                        "category": "PORT_SCAN",
                        "title": f"Multi-port scan pattern from {src_ip} ({len(unique_ports)} ports)",
                        "evidence": {
                            "unique_ports_count": len(unique_ports),
                            "sample_ports": unique_ports[:20],
                            "window_seconds": port_win,
                            "threshold": port_thresh,
                            "attempt_count": len(ps_events),
                        },
                        "severity": risk["severity"],
                        "risk_score": risk["risk_score"],
                        "risk_factors": risk["risk_factors"],
                        "explanation": (
                            f"Source {src_ip} probed {len(unique_ports)} distinct destination ports "
                            f"within {port_win}s (threshold={port_thresh}). {risk['explanation']}"
                        ),
                        "ml_anomaly_score": ml_score,
                        "is_synthetic": is_synthetic,
                    }
                )

            # B. Traffic Anomaly (Packet Rate Spike)
            tr_cutoff = now - timedelta(seconds=traffic_win)
            tr_events = [p for p in pkt_buf if p[0] >= tr_cutoff]
            if len(tr_events) >= traffic_thresh and not self._in_cooldown(
                src_ip, "TRAFFIC_ANOMALY", now, cooldown
            ):
                total_bytes = sum(p[4] for p in tr_events)
                risk = calculate_risk_score(
                    category="TRAFFIC_ANOMALY",
                    event_frequency=len(tr_events),
                    indicator_count=2,
                    historical_recurrence=recurrence,
                    ml_anomaly_score=ml_score,
                    evidence_confidence=0.80,
                    weights=risk_weights,
                )
                self._mark_alerted(src_ip, "TRAFFIC_ANOMALY", now)
                alerts.append(
                    {
                        "timestamp": now,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "protocol": protocol,
                        "category": "TRAFFIC_ANOMALY",
                        "title": f"Abnormal traffic volume burst from {src_ip}",
                        "evidence": {
                            "packets_in_window": len(tr_events),
                            "bytes_in_window": total_bytes,
                            "window_seconds": traffic_win,
                            "threshold": traffic_thresh,
                        },
                        "severity": risk["severity"],
                        "risk_score": risk["risk_score"],
                        "risk_factors": risk["risk_factors"],
                        "explanation": (
                            f"Observed {len(tr_events)} packets ({total_bytes} bytes) from {src_ip} "
                            f"in {traffic_win}s (threshold={traffic_thresh}). {risk['explanation']}"
                        ),
                        "ml_anomaly_score": ml_score,
                        "is_synthetic": is_synthetic,
                    }
                )

            # C. DNS Anomaly Detection (High frequency or high-entropy/long domain names)
            dns_buf = self._src_dns.get(src_ip, deque())
            dns_cutoff = now - timedelta(seconds=dns_win)
            dns_recent = [d for d in dns_buf if d[0] >= dns_cutoff]
            suspicious_domains = [
                d[1]
                for d in dns_recent
                if d[1] and (len(d[1]) > 55 or _shannon_entropy(d[1].split(".")[0]) > 3.85)
            ]
            if (
                len(dns_recent) >= dns_thresh or len(suspicious_domains) >= 5
            ) and not self._in_cooldown(src_ip, "DNS_ANOMALY", now, cooldown):
                indicators = 1 + (1 if len(dns_recent) >= dns_thresh else 0) + (
                    1 if len(suspicious_domains) >= 3 else 0
                )
                risk = calculate_risk_score(
                    category="DNS_ANOMALY",
                    event_frequency=len(dns_recent) * 2.0,
                    indicator_count=indicators,
                    historical_recurrence=recurrence,
                    ml_anomaly_score=ml_score,
                    evidence_confidence=0.84,
                    weights=risk_weights,
                )
                self._mark_alerted(src_ip, "DNS_ANOMALY", now)
                alerts.append(
                    {
                        "timestamp": now,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "protocol": "DNS",
                        "category": "DNS_ANOMALY",
                        "title": f"Unusual DNS activity from {src_ip}",
                        "evidence": {
                            "dns_queries_in_window": len(dns_recent),
                            "threshold": dns_thresh,
                            "window_seconds": dns_win,
                            "high_entropy_or_long_domains": list(dict.fromkeys(suspicious_domains))[:10],
                        },
                        "severity": risk["severity"],
                        "risk_score": risk["risk_score"],
                        "risk_factors": risk["risk_factors"],
                        "explanation": (
                            f"Source {src_ip} issued {len(dns_recent)} DNS queries in {dns_win}s "
                            f"({len(suspicious_domains)} high-entropy/long labels). {risk['explanation']}"
                        ),
                        "ml_anomaly_score": ml_score,
                        "is_synthetic": is_synthetic,
                    }
                )

            # D. Connection Flood Pattern Detection
            cf_cutoff = now - timedelta(seconds=conn_win)
            cf_events = [p for p in pkt_buf if p[0] >= cf_cutoff]
            # Count connections to same destination/port pair
            target_pair_counts: dict[tuple[str, Any], int] = defaultdict(int)
            for _, d_ip, d_port, _, _ in cf_events:
                target_pair_counts[(d_ip, d_port)] += 1
            max_pair, max_pair_count = (
                max(target_pair_counts.items(), key=lambda item: item[1])
                if target_pair_counts
                else ((dst_ip, dst_port), 0)
            )
            if max_pair_count >= conn_thresh and not self._in_cooldown(
                src_ip, "CONNECTION_FLOOD", now, cooldown
            ):
                risk = calculate_risk_score(
                    category="CONNECTION_FLOOD",
                    event_frequency=max_pair_count * 1.5,
                    indicator_count=3,
                    historical_recurrence=recurrence,
                    ml_anomaly_score=ml_score,
                    evidence_confidence=0.88,
                    weights=risk_weights,
                )
                self._mark_alerted(src_ip, "CONNECTION_FLOOD", now)
                alerts.append(
                    {
                        "timestamp": now,
                        "src_ip": src_ip,
                        "dst_ip": max_pair[0],
                        "protocol": protocol,
                        "category": "CONNECTION_FLOOD",
                        "title": f"Connection flood pattern from {src_ip} -> {max_pair[0]}:{max_pair[1]}",
                        "evidence": {
                            "target_ip": max_pair[0],
                            "target_port": max_pair[1],
                            "connection_attempts": max_pair_count,
                            "window_seconds": conn_win,
                            "threshold": conn_thresh,
                        },
                        "severity": risk["severity"],
                        "risk_score": risk["risk_score"],
                        "risk_factors": risk["risk_factors"],
                        "explanation": (
                            f"Repeated connection attempts ({max_pair_count}) from {src_ip} to "
                            f"{max_pair[0]}:{max_pair[1]} within {conn_win}s (threshold={conn_thresh}). "
                            f"{risk['explanation']}"
                        ),
                        "ml_anomaly_score": ml_score,
                        "is_synthetic": is_synthetic,
                    }
                )

        return alerts
