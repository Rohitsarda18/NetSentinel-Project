"""Dynamic Risk Scoring Engine (0-100) for NetSentinel."""

from typing import Any


CATEGORY_BASE_SCORES = {
    "PORT_SCAN": 68,
    "CONNECTION_FLOOD": 72,
    "DNS_ANOMALY": 58,
    "TRAFFIC_ANOMALY": 54,
    "ML_ANOMALY": 45,
}


def score_to_severity(score: int) -> str:
    """Map numeric risk score (0-100) to severity band."""
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def calculate_risk_score(
    category: str,
    event_frequency: float,
    indicator_count: int,
    historical_recurrence: int = 0,
    ml_anomaly_score: float = 0.0,
    evidence_confidence: float = 0.75,
    weights: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Compute bounded 0-100 risk score with transparent breakdown."""
    w = weights or {
        "category_base": 0.35,
        "frequency": 0.20,
        "indicators": 0.15,
        "recurrence": 0.10,
        "ml_score": 0.12,
        "confidence": 0.08,
    }

    base_component = CATEGORY_BASE_SCORES.get(category, 45)
    freq_component = min(100.0, max(0.0, (event_frequency / 120.0) * 100.0))
    indicator_component = min(100.0, max(15.0, indicator_count * 22.0))
    recurrence_component = min(100.0, historical_recurrence * 20.0)
    ml_component = min(100.0, max(0.0, ml_anomaly_score * 100.0))
    confidence_component = min(100.0, max(0.0, evidence_confidence * 100.0))

    raw_weighted = (
        base_component * w.get("category_base", 0.35)
        + freq_component * w.get("frequency", 0.20)
        + indicator_component * w.get("indicators", 0.15)
        + recurrence_component * w.get("recurrence", 0.10)
        + ml_component * w.get("ml_score", 0.12)
        + confidence_component * w.get("confidence", 0.08)
    )

    # Boost moderately when multiple strong signals agree, bounded [0, 100]
    corroboration_bonus = 10.0 if (indicator_count >= 3 and ml_anomaly_score >= 0.55) else 0.0
    final_score = int(round(min(100.0, max(0.0, raw_weighted + corroboration_bonus))))
    severity = score_to_severity(final_score)

    factors = {
        "category_base": round(base_component, 1),
        "frequency_intensity": round(freq_component, 1),
        "suspicious_indicators": round(indicator_component, 1),
        "historical_recurrence": round(recurrence_component, 1),
        "ml_anomaly_contribution": round(ml_component, 1),
        "evidence_confidence": round(confidence_component, 1),
        "corroboration_bonus": round(corroboration_bonus, 1),
    }

    explanation = (
        f"Risk score {final_score}/100 ({severity}) derived from {category} base={base_component}, "
        f"frequency={factors['frequency_intensity']}, indicators={indicator_count}, "
        f"recurrence={historical_recurrence}, ML={factors['ml_anomaly_contribution']}%, "
        f"confidence={factors['evidence_confidence']}%."
    )

    return {
        "risk_score": final_score,
        "severity": severity,
        "risk_factors": factors,
        "explanation": explanation,
    }


def aggregate_incident_risk(alert_scores: list[int], unique_categories: int) -> tuple[int, str]:
    """Combine correlated alert scores without double-counting duplicate signals.

    Uses max alert score plus diminishing-returns diversity bonus for distinct
    attack/anomaly categories rather than summing alert scores linearly.
    """
    if not alert_scores:
        return 0, "Low"
    peak = max(alert_scores)
    diversity_bonus = min(15, max(0, unique_categories - 1) * 7)
    # Small logarithmic bump for repeated correlated alerts without linear inflation
    volume_bonus = min(8, max(0, len(alert_scores) - 1) * 2)
    combined = min(100, peak + diversity_bonus + volume_bonus)
    return combined, score_to_severity(combined)
