#!/usr/bin/env python3
"""
AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications — Explainable AI (XAI) Threat Detection Inference Engine.
Loads the trained 10-feature Standardized Logistic Regression + Prototype Classifier artifact
and generates transparent feature attributions directly from model coefficients,
standardized Z-scores, and observed input values.
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List

from model_trainer import ARTIFACT_PATH, FEATURE_LABELS, FEATURE_NAMES, train_and_save

SUSPICIOUS_PATTERNS = [
    re.compile(r"(\bunion\b.*\bselect\b|\bor\b\s+1\s*=\s*1|;\s*drop\s+table|--\s*$)", re.IGNORECASE),
    re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE),
    re.compile(r"(\.\./\.\./|/etc/passwd|/etc/shadow|\$\(.*\)|;\s*(cat|wget|curl|nc|bash)\b)", re.IGNORECASE),
    re.compile(r"(sts:AssumeRole|RootAdmin|/admin/export|token=.*debug)", re.IGNORECASE),
]

_CACHED_MODEL: Dict[str, Any] | None = None


def load_model() -> Dict[str, Any]:
    global _CACHED_MODEL
    if _CACHED_MODEL is not None:
        return _CACHED_MODEL
    if not os.path.exists(ARTIFACT_PATH):
        _CACHED_MODEL = train_and_save(ARTIFACT_PATH)
    else:
        with open(ARTIFACT_PATH, "r", encoding="utf-8") as fh:
            loaded = json.load(fh)
        if loaded.get("feature_names") != FEATURE_NAMES:
            _CACHED_MODEL = train_and_save(ARTIFACT_PATH)
        else:
            _CACHED_MODEL = loaded
    return _CACHED_MODEL


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _sigmoid(x: float) -> float:
    x = _clamp(x, -25.0, 25.0)
    return 1.0 / (1.0 + math.exp(-x))


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def inspect_request_behavior(request_sample: str) -> float:
    """Compute a 0..1 suspiciousness score from an observed HTTP/request payload."""
    if not request_sample or not request_sample.strip():
        return 0.0
    hits = sum(1 for pat in SUSPICIOUS_PATTERNS if pat.search(request_sample))
    entropy = shannon_entropy(request_sample)
    entropy_component = 0.25 if entropy > 4.9 and len(request_sample) > 24 else 0.0
    pattern_component = min(0.95, 0.55 + 0.20 * (hits - 1)) if hits > 0 else 0.0
    return round(_clamp(max(pattern_component, entropy_component), 0.0, 1.0), 3)


def _extract_feature_vector(event: Dict[str, Any]) -> Dict[str, float]:
    sample = str(event.get("request_sample") or event.get("sample_payload") or "")
    computed_req_score = inspect_request_behavior(sample) if sample else 0.0

    return {
        "failed_login_attempts": _clamp(float(event.get("failed_login_attempts", 0.0)), 0.0, 500.0),
        "login_frequency_per_min": _clamp(float(event.get("login_frequency_per_min", 2.0)), 0.0, 2000.0),
        "unique_ips_for_user": _clamp(float(event.get("unique_ips_for_user", 1.0)), 1.0, 500.0),
        "ip_reputation_risk": _clamp(float(event.get("ip_reputation_risk", 0.05)), 0.0, 1.0),
        "unusual_hour_or_geo_score": _clamp(float(event.get("unusual_hour_or_geo_score", 0.05)), 0.0, 1.0),
        "endpoint_access_rate": _clamp(float(event.get("endpoint_access_rate", 16.0)), 0.0, 10000.0),
        "unique_endpoints_accessed": _clamp(float(event.get("unique_endpoints_accessed", 4.0)), 0.0, 2000.0),
        "suspicious_payload_score": _clamp(
            max(float(event.get("suspicious_payload_score", 0.0)), computed_req_score), 0.0, 1.0
        ),
        "unknown_device_risk": _clamp(float(event.get("unknown_device_risk", 0.05)), 0.0, 1.0),
        "abnormal_file_upload_score": _clamp(float(event.get("abnormal_file_upload_score", 0.0)), 0.0, 1.0),
    }


def _assign_severity(risk_score: float) -> str:
    if risk_score >= 85.0:
        return "CRITICAL"
    if risk_score >= 60.0:
        return "HIGH"
    if risk_score >= 30.0:
        return "MEDIUM"
    return "LOW"


def analyze_event(event: Dict[str, Any]) -> Dict[str, Any]:
    model = load_model()
    features = _extract_feature_vector(event)

    means: List[float] = model["scaler"]["means"]
    stds: List[float] = model["scaler"]["stds"]
    weights: List[float] = model["logistic_regression"]["weights"]
    bias: float = model["logistic_regression"]["bias"]
    centroids: Dict[str, List[float]] = model["category_centroids"]

    z_vec: List[float] = []
    logit_contributions: List[float] = []
    total_logit = bias

    for idx, fname in enumerate(FEATURE_NAMES):
        z = (features[fname] - means[idx]) / stds[idx]
        contrib = weights[idx] * z
        z_vec.append(z)
        logit_contributions.append(contrib)
        total_logit += contrib

    probability = _sigmoid(total_logit)
    risk_score = round(_clamp(probability * 100.0, 0.0, 100.0), 1)
    severity = _assign_severity(risk_score)

    if risk_score < 30.0:
        threat_classification = "Normal Activity"
    else:
        threat_centroids = {k: v for k, v in centroids.items() if k != "Normal Login"}
        threat_classification = min(
            threat_centroids.keys(),
            key=lambda c: sum((z_vec[i] - threat_centroids[c][i]) ** 2 for i in range(len(FEATURE_NAMES))),
        )

    positive_sum = sum(max(0.0, c) for c in logit_contributions)
    factors: List[Dict[str, Any]] = []
    for idx, fname in enumerate(FEATURE_NAMES):
        contrib = logit_contributions[idx]
        share_pct = round((max(0.0, contrib) / positive_sum) * 100.0, 1) if positive_sum > 1e-6 else 0.0
        factors.append(
            {
                "feature": fname,
                "label": FEATURE_LABELS[fname],
                "observed_value": round(features[fname], 3),
                "baseline_mean": round(means[idx], 3),
                "z_score": round(z_vec[idx], 2),
                "model_weight": round(weights[idx], 4),
                "logit_contribution": round(contrib, 3),
                "risk_share_pct": share_pct,
                "direction": "risk_increasing" if contrib > 0.1 else ("protective" if contrib < -0.1 else "neutral"),
            }
        )

    factors.sort(key=lambda item: abs(item["logit_contribution"]), reverse=True)
    top_drivers = [f for f in factors if f["logit_contribution"] > 0.15][:3]

    if risk_score >= 30.0 and top_drivers:
        driver_desc = "; ".join(
            f"{d['label']} observed at {d['observed_value']} (baseline {d['baseline_mean']}, z={d['z_score']:+.2f}, log-odds {d['logit_contribution']:+.2f})"
            for d in top_drivers
        )
        summary = (
            f"Classified as '{threat_classification}' ({severity}, risk score {risk_score}/100, "
            f"model probability {probability:.3f}). Primary model factors: {driver_desc}."
        )
    else:
        summary = (
            f"Classified as '{threat_classification}' ({severity}, risk score {risk_score}/100, "
            f"model probability {probability:.3f}). Observed features align within normal baseline variance."
        )

    confidence = round(_clamp(0.55 + abs(probability - 0.5) * 0.88, 0.55, 0.99), 3)

    return {
        "model_name": model["model_name"],
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "threat_classification": threat_classification,
        "risk_score": risk_score,
        "probability": round(probability, 4),
        "confidence": confidence,
        "severity": severity,
        "features": features,
        "model_metrics": model["metrics"],
        "explanation": {
            "method": "Standardized Logistic Regression Log-Odds Attribution (w_i * z_i)",
            "summary": summary,
            "logit_bias": round(bias, 4),
            "total_logit": round(total_logit, 4),
            "top_contributing_features": [d["label"] for d in top_drivers],
            "feature_contributions": factors,
        },
    }


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "--metrics":
        model = load_model()
        print(json.dumps({"model_name": model["model_name"], "trained_at": model["trained_at"], "metrics": model["metrics"]}))
        return

    raw = sys.stdin.read().strip()
    if not raw and len(sys.argv) > 1:
        raw = sys.argv[1]
    payload = json.loads(raw) if raw else {}
    print(json.dumps(analyze_event(payload)))


if __name__ == "__main__":
    main()
