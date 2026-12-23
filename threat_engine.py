
import re
import math


def assess_threat(record, anomaly_score, baseline=None):
    """
    Defensive risk assessment for an anomalous network record.
    Anomaly score is a statistical signal, not proof of an attack.
    """
    score = float(anomaly_score)
    score = max(0.0, min(100.0, score))

    if score >= 80:
        level = "Critical"
    elif score >= 60:
        level = "High"
    elif score >= 30:
        level = "Medium"
    else:
        level = "Low"

    feature_names = [str(k).lower() for k in record.keys()]
    reasons = []
    solutions = []

    def has_feature(*words):
        return any(any(word in name for word in words)
                   for name in feature_names)

    if has_feature("packet", "bytes", "flow"):
        reasons.append(
            "Network traffic volume or flow behaviour differs from the learned baseline."
        )
        solutions.extend([
            "Review traffic volume and identify the source device.",
            "Compare the activity with normal usage and approved services."
        ])

    if has_feature("port", "protocol"):
        reasons.append(
            "Port or protocol-related network features are available for investigation."
        )
        solutions.extend([
            "Verify whether the destination service and port are expected.",
            "Review firewall and connection logs for the affected device."
        ])

    if has_feature("duration", "iat", "rate"):
        reasons.append(
            "Connection timing or traffic-rate features may be contributing to the anomaly."
        )
        solutions.extend([
            "Check connection frequency and timing against normal network behaviour.",
            "Investigate repeated unusual connections if confirmed in the logs."
        ])

    if not reasons:
        reasons.append(
            "The record differs statistically from the dataset's learned normal pattern."
        )

    if level in ("High", "Critical"):
        solutions.extend([
            "Prioritize analyst review and preserve relevant network logs.",
            "If unauthorized activity is confirmed, follow your organization's incident response process."
        ])
    elif level == "Medium":
        solutions.append(
            "Monitor the source and compare subsequent records before taking action."
        )
    else:
        solutions.append(
            "Continue routine monitoring; this score alone does not indicate a confirmed threat."
        )

    # Keep recommendations unique and concise.
    solutions = list(dict.fromkeys(solutions))

    return {
        "risk_score": round(score, 1),
        "risk_level": level,
        "threat_reason": " ".join(reasons),
        "recommended_solutions": solutions
    }
