"""Scikit-learn Isolation Forest Anomaly Detection Engine for NetSentinel.

NOTE: Unsupervised anomaly detection identifies statistical deviations from
learned baseline behavior; it does NOT confirm a cyberattack on its own.
"""

from collections import defaultdict
from datetime import datetime, timezone
import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger("netsentinel.ml")

FEATURE_COLUMNS = [
    "packet_frequency",
    "connection_frequency",
    "unique_dst_ips",
    "unique_dst_ports",
    "tcp_ratio",
    "udp_ratio",
    "icmp_ratio",
    "avg_packet_size",
    "dns_request_frequency",
]


def generate_synthetic_training_dataset(
    n_normal: int = 800, n_anomalous: int = 120, seed: int = 42
) -> tuple[pd.DataFrame, np.ndarray]:
    """Generate clearly labeled synthetic baseline & anomalous feature vectors.

    Used only to initialize/evaluate the unsupervised model when labeled
    real-world enterprise baseline traffic is not yet available.
    """
    rng = np.random.default_rng(seed)

    # Normal office/lab network window behavior (per source IP per 30s window)
    normal_pkt_freq = rng.gamma(shape=3.0, scale=8.0, size=n_normal).clip(1, 70)
    normal_conn_freq = (normal_pkt_freq * rng.uniform(0.2, 0.55, size=n_normal)).clip(1, 30)
    normal_dst_ips = rng.integers(1, 6, size=n_normal).astype(float)
    normal_dst_ports = rng.integers(1, 5, size=n_normal).astype(float)
    proto_dirichlet = rng.dirichlet([6.0, 2.5, 0.5], size=n_normal)
    normal_pkt_size = rng.normal(loc=540.0, scale=190.0, size=n_normal).clip(64, 1500)
    normal_dns_freq = rng.poisson(lam=3.0, size=n_normal).astype(float)

    normal_df = pd.DataFrame(
        {
            "packet_frequency": normal_pkt_freq,
            "connection_frequency": normal_conn_freq,
            "unique_dst_ips": normal_dst_ips,
            "unique_dst_ports": normal_dst_ports,
            "tcp_ratio": proto_dirichlet[:, 0],
            "udp_ratio": proto_dirichlet[:, 1],
            "icmp_ratio": proto_dirichlet[:, 2],
            "avg_packet_size": normal_pkt_size,
            "dns_request_frequency": normal_dns_freq,
        }
    )

    # Anomalous patterns (port sweeps, traffic bursts, DNS bursts)
    anomalous_rows = []
    for i in range(n_anomalous):
        mode = i % 3
        if mode == 0:  # Multi-port sweep profile
            anomalous_rows.append(
                {
                    "packet_frequency": float(rng.uniform(45, 220)),
                    "connection_frequency": float(rng.uniform(35, 160)),
                    "unique_dst_ips": float(rng.integers(1, 8)),
                    "unique_dst_ports": float(rng.integers(15, 120)),
                    "tcp_ratio": float(rng.uniform(0.85, 1.0)),
                    "udp_ratio": float(rng.uniform(0.0, 0.12)),
                    "icmp_ratio": float(rng.uniform(0.0, 0.03)),
                    "avg_packet_size": float(rng.uniform(54, 96)),
                    "dns_request_frequency": float(rng.integers(0, 5)),
                }
            )
        elif mode == 1:  # Traffic/connection burst profile
            anomalous_rows.append(
                {
                    "packet_frequency": float(rng.uniform(180, 650)),
                    "connection_frequency": float(rng.uniform(90, 340)),
                    "unique_dst_ips": float(rng.integers(1, 5)),
                    "unique_dst_ports": float(rng.integers(1, 8)),
                    "tcp_ratio": float(rng.uniform(0.7, 0.98)),
                    "udp_ratio": float(rng.uniform(0.02, 0.25)),
                    "icmp_ratio": float(rng.uniform(0.0, 0.1)),
                    "avg_packet_size": float(rng.uniform(900, 1490)),
                    "dns_request_frequency": float(rng.integers(0, 10)),
                }
            )
        else:  # High-frequency DNS burst profile
            anomalous_rows.append(
                {
                    "packet_frequency": float(rng.uniform(50, 260)),
                    "connection_frequency": float(rng.uniform(25, 140)),
                    "unique_dst_ips": float(rng.integers(1, 4)),
                    "unique_dst_ports": float(rng.integers(1, 3)),
                    "tcp_ratio": float(rng.uniform(0.05, 0.25)),
                    "udp_ratio": float(rng.uniform(0.75, 0.95)),
                    "icmp_ratio": 0.0,
                    "avg_packet_size": float(rng.uniform(95, 240)),
                    "dns_request_frequency": float(rng.integers(40, 180)),
                }
            )

    anomalous_df = pd.DataFrame(anomalous_rows)
    full_df = pd.concat([normal_df, anomalous_df], ignore_index=True)
    labels = np.array([1] * n_normal + [-1] * n_anomalous)  # 1=normal, -1=anomalous
    return full_df, labels


def extract_features_from_events(events: list[dict[str, Any]]) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    """Aggregate raw packet metadata events into per-source-IP feature vectors."""
    if not events:
        return pd.DataFrame(columns=FEATURE_COLUMNS), []

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        src = ev.get("src_ip") or "0.0.0.0"
        grouped[src].append(ev)

    rows = []
    meta = []
    for src_ip, evs in grouped.items():
        total = len(evs)
        dst_ips = {e.get("dst_ip") for e in evs if e.get("dst_ip")}
        dst_ports = {e.get("dst_port") for e in evs if e.get("dst_port") is not None}
        tcp_cnt = sum(1 for e in evs if e.get("protocol") in ("TCP", "HTTP", "HTTPS"))
        udp_cnt = sum(1 for e in evs if e.get("protocol") in ("UDP", "DNS"))
        icmp_cnt = sum(1 for e in evs if e.get("protocol") == "ICMP")
        dns_cnt = sum(1 for e in evs if e.get("protocol") == "DNS" or e.get("dns_query"))
        sizes = [float(e.get("packet_size") or 0) for e in evs]

        # Estimate span in 30s windows (minimum 1 window)
        timestamps = []
        for e in evs:
            ts = e.get("timestamp")
            if isinstance(ts, datetime):
                timestamps.append(ts)
            elif isinstance(ts, str):
                try:
                    timestamps.append(datetime.fromisoformat(ts.replace("Z", "")))
                except ValueError:
                    pass
        span_sec = 30.0
        if len(timestamps) >= 2:
            span_sec = max(10.0, (max(timestamps) - min(timestamps)).total_seconds())
        window_factor = max(1.0, span_sec / 30.0)

        unique_conns = len({(e.get("dst_ip"), e.get("dst_port"), e.get("protocol")) for e in evs})
        feature_row = {
            "packet_frequency": round(total / window_factor, 3),
            "connection_frequency": round(unique_conns / window_factor, 3),
            "unique_dst_ips": float(len(dst_ips)),
            "unique_dst_ports": float(len(dst_ports)),
            "tcp_ratio": round(tcp_cnt / total, 4),
            "udp_ratio": round(udp_cnt / total, 4),
            "icmp_ratio": round(icmp_cnt / total, 4),
            "avg_packet_size": round(float(np.mean(sizes)) if sizes else 0.0, 2),
            "dns_request_frequency": round(dns_cnt / window_factor, 3),
        }
        rows.append(feature_row)
        meta.append({"src_ip": src_ip, "sample_events": total, "features": feature_row})

    return pd.DataFrame(rows, columns=FEATURE_COLUMNS), meta


class AnomalyDetectionEngine:
    """Wrapper around Scikit-learn Isolation Forest with persistence and metrics."""

    def __init__(self, model_path: str, contamination: float = 0.08):
        self.model_path = Path(model_path)
        self.contamination = contamination
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=42,
            n_jobs=1,
        )
        self.is_trained = False
        self.trained_at: str | None = None
        self.training_source = "SYNTHETIC_LAB_BASELINE"
        self.metrics: dict[str, Any] = {}
        self.false_positive_reports: int = 0
        self.total_predictions: int = 0
        self.anomalous_predictions: int = 0

        self._load_or_initialize()

    def _load_or_initialize(self) -> None:
        if self.model_path.exists():
            try:
                bundle = joblib.load(self.model_path)
                self.scaler = bundle["scaler"]
                self.model = bundle["model"]
                self.metrics = bundle.get("metrics", {})
                self.trained_at = bundle.get("trained_at")
                self.training_source = bundle.get("training_source", "PERSISTED_MODEL")
                self.false_positive_reports = bundle.get("false_positive_reports", 0)
                self.is_trained = True
                return
            except Exception as exc:
                logger.warning("Failed to load persisted ML model, retraining: %s", exc)
        self.train_on_synthetic_baseline()

    def save(self) -> None:
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "scaler": self.scaler,
                "model": self.model,
                "metrics": self.metrics,
                "trained_at": self.trained_at,
                "training_source": self.training_source,
                "false_positive_reports": self.false_positive_reports,
            },
            self.model_path,
        )

    def train_on_synthetic_baseline(self, contamination: float | None = None) -> dict[str, Any]:
        """Train Isolation Forest on synthetic baseline and evaluate on labeled holdout."""
        if contamination is not None:
            self.contamination = float(contamination)

        train_df, _ = generate_synthetic_training_dataset(n_normal=900, n_anomalous=80, seed=42)
        eval_df, eval_labels = generate_synthetic_training_dataset(n_normal=300, n_anomalous=50, seed=99)

        X_train = self.scaler.fit_transform(train_df[FEATURE_COLUMNS])
        self.model = IsolationForest(
            n_estimators=150,
            contamination=self.contamination,
            random_state=42,
            n_jobs=1,
        )
        self.model.fit(X_train)

        X_eval = self.scaler.transform(eval_df[FEATURE_COLUMNS])
        preds = self.model.predict(X_eval)  # 1 normal, -1 anomaly

        # Convert to binary 1=anomaly, 0=normal for evaluation metrics
        y_true = (eval_labels == -1).astype(int)
        y_pred = (preds == -1).astype(int)

        self.metrics = {
            "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
            "training_samples": int(len(train_df)),
            "evaluation_samples": int(len(eval_df)),
            "contamination": self.contamination,
            "is_synthetic_training_data": True,
            "evaluation_note": (
                "Metrics measured against clearly labeled synthetic baseline/anomaly holdout; "
                "unsupervised anomaly scores indicate statistical deviation, not confirmed cyberattacks."
            ),
        }
        self.is_trained = True
        self.training_source = "SYNTHETIC_LAB_BASELINE"
        self.trained_at = datetime.now(timezone.utc).isoformat()
        self.save()
        return self.metrics

    def train_from_events(self, events: list[dict[str, Any]], contamination: float | None = None) -> dict[str, Any]:
        """Retrain on captured normal events blended with synthetic baseline if small."""
        if contamination is not None:
            self.contamination = float(contamination)

        df, _ = extract_features_from_events(events)
        if len(df) < 25:
            # Blend real captured windows with synthetic baseline so Isolation Forest stays stable
            synth_df, _ = generate_synthetic_training_dataset(n_normal=500, n_anomalous=40, seed=17)
            combined = pd.concat([df, synth_df], ignore_index=True)
            source_label = "HYBRID_CAPTURED_AND_SYNTHETIC"
        else:
            combined = df
            source_label = "CAPTURED_TRAFFIC_BASELINE"

        X_train = self.scaler.fit_transform(combined[FEATURE_COLUMNS])
        self.model = IsolationForest(
            n_estimators=150,
            contamination=self.contamination,
            random_state=42,
            n_jobs=1,
        )
        self.model.fit(X_train)

        eval_df, eval_labels = generate_synthetic_training_dataset(n_normal=300, n_anomalous=50, seed=99)
        X_eval = self.scaler.transform(eval_df[FEATURE_COLUMNS])
        preds = self.model.predict(X_eval)
        y_true = (eval_labels == -1).astype(int)
        y_pred = (preds == -1).astype(int)

        self.metrics = {
            "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
            "training_samples": int(len(combined)),
            "evaluation_samples": int(len(eval_df)),
            "contamination": self.contamination,
            "is_synthetic_training_data": source_label != "CAPTURED_TRAFFIC_BASELINE",
            "evaluation_note": (
                "Unsupervised Isolation Forest model; anomalies require analyst/rule corroboration "
                "and do not independently confirm malicious intent."
            ),
        }
        self.is_trained = True
        self.training_source = source_label
        self.trained_at = datetime.now(timezone.utc).isoformat()
        self.save()
        return self.metrics

    def predict_events(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Score a batch of network events per source IP."""
        df, meta = extract_features_from_events(events)
        if df.empty:
            return []

        X = self.scaler.transform(df[FEATURE_COLUMNS])
        raw_preds = self.model.predict(X)  # 1 normal, -1 anomalous
        # decision_function: positive => inlier, negative => outlier
        decision_scores = self.model.decision_function(X)

        results = []
        for idx, info in enumerate(meta):
            is_anom = bool(raw_preds[idx] == -1)
            # Normalize anomaly severity into [0.0, 1.0] where higher means more anomalous
            normalized_score = float(np.clip(0.5 - decision_scores[idx], 0.0, 1.0))
            self.total_predictions += 1
            if is_anom:
                self.anomalous_predictions += 1

            results.append(
                {
                    "src_ip": info["src_ip"],
                    "sample_events": info["sample_events"],
                    "features": info["features"],
                    "is_anomalous": is_anom,
                    "label": "ANOMALOUS" if is_anom else "NORMAL",
                    "anomaly_score": round(normalized_score, 4),
                    "decision_margin": round(float(decision_scores[idx]), 4),
                    "disclaimer": "Statistical anomaly only; does not confirm a cyberattack.",
                }
            )
        return results

    def record_false_positive(self) -> None:
        self.false_positive_reports += 1
        self.save()

    def get_status(self) -> dict[str, Any]:
        fp_rate = (
            round(self.false_positive_reports / max(1, self.anomalous_predictions), 4)
            if self.anomalous_predictions
            else 0.0
        )
        return {
            "model_type": "IsolationForest (scikit-learn)",
            "is_trained": self.is_trained,
            "trained_at": self.trained_at,
            "training_source": self.training_source,
            "feature_columns": FEATURE_COLUMNS,
            "metrics": self.metrics,
            "false_positive_reports": self.false_positive_reports,
            "estimated_false_positive_rate": fp_rate,
            "disclaimer": (
                "Unsupervised anomaly detection highlights unusual statistical patterns and "
                "does not confirm a cyberattack without corroborating evidence."
            ),
        }
