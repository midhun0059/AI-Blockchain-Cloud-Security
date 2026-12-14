#!/usr/bin/env python3
"""
AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications — Lightweight Standardized Logistic Regression & Prototype Classifier Trainer.
Uses Python standard library only (Android Termux ARM64 compatible) to train a reproducible
anomaly-detection model across 10 telemetry features (including device risk and file-upload behaviour),
evaluate on a held-out test split, and persist weights + real metrics.
"""

from __future__ import annotations

import json
import math
import os
import random
from datetime import datetime, timezone
from typing import Dict, List, Tuple

FEATURE_NAMES = [
    "failed_login_attempts",
    "login_frequency_per_min",
    "unique_ips_for_user",
    "ip_reputation_risk",
    "unusual_hour_or_geo_score",
    "endpoint_access_rate",
    "unique_endpoints_accessed",
    "suspicious_payload_score",
    "unknown_device_risk",
    "abnormal_file_upload_score",
]

FEATURE_LABELS = {
    "failed_login_attempts": "Failed Login Attempts",
    "login_frequency_per_min": "Login Frequency (/min)",
    "unique_ips_for_user": "Distinct Source IPs",
    "ip_reputation_risk": "Source IP Risk Score",
    "unusual_hour_or_geo_score": "Unusual Time / Geo Score",
    "endpoint_access_rate": "Endpoint Request Rate (/min)",
    "unique_endpoints_accessed": "Unique Endpoints Accessed",
    "suspicious_payload_score": "Suspicious Request Pattern Score",
    "unknown_device_risk": "Device Unfamiliarity & Risk",
    "abnormal_file_upload_score": "Abnormal File-Upload Behaviour",
}

ARTIFACT_PATH = os.path.join(os.path.dirname(__file__), "model_artifact.json")


def _clamp(v: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, v))


def _sigmoid(x: float) -> float:
    x = _clamp(x, -25.0, 25.0)
    return 1.0 / (1.0 + math.exp(-x))


def _generate_dataset(seed: int = 2026) -> List[Tuple[List[float], int, str]]:
    rng = random.Random(seed)
    rows: List[Tuple[List[float], int, str]] = []

    def sample_normal() -> List[float]:
        return [
            _clamp(rng.gauss(0.3, 0.6), 0, 2),
            _clamp(rng.gauss(2.0, 1.2), 0.2, 7),
            _clamp(rng.gauss(1.1, 0.3), 1, 2),
            _clamp(rng.gauss(0.06, 0.05), 0.0, 0.22),
            _clamp(rng.gauss(0.08, 0.06), 0.0, 0.25),
            _clamp(rng.gauss(16.0, 7.0), 1, 45),
            _clamp(rng.gauss(4.0, 2.0), 1, 9),
            _clamp(rng.gauss(0.02, 0.03), 0.0, 0.12),
            _clamp(rng.gauss(0.06, 0.05), 0.0, 0.22),
            _clamp(rng.gauss(0.03, 0.04), 0.0, 0.15),
        ]

    def sample_bruteforce() -> List[float]:
        return [
            _clamp(rng.gauss(24.0, 8.0), 8, 80),
            _clamp(rng.gauss(38.0, 12.0), 12, 95),
            _clamp(rng.gauss(1.8, 0.9), 1, 6),
            _clamp(rng.gauss(0.58, 0.18), 0.2, 0.95),
            _clamp(rng.gauss(0.42, 0.20), 0.05, 0.9),
            _clamp(rng.gauss(45.0, 15.0), 15, 110),
            _clamp(rng.gauss(3.0, 1.2), 1, 8),
            _clamp(rng.gauss(0.06, 0.05), 0.0, 0.25),
            _clamp(rng.gauss(0.45, 0.20), 0.1, 0.9),
            _clamp(rng.gauss(0.05, 0.05), 0.0, 0.2),
        ]

    def sample_abnormal_login_freq() -> List[float]:
        return [
            _clamp(rng.gauss(4.5, 2.5), 1, 12),
            _clamp(rng.gauss(52.0, 15.0), 20, 120),
            _clamp(rng.gauss(4.5, 1.6), 2, 12),
            _clamp(rng.gauss(0.36, 0.15), 0.1, 0.75),
            _clamp(rng.gauss(0.48, 0.18), 0.1, 0.9),
            _clamp(rng.gauss(70.0, 22.0), 25, 160),
            _clamp(rng.gauss(7.0, 2.5), 3, 15),
            _clamp(rng.gauss(0.08, 0.06), 0.0, 0.3),
            _clamp(rng.gauss(0.42, 0.18), 0.1, 0.85),
            _clamp(rng.gauss(0.05, 0.05), 0.0, 0.2),
        ]

    def sample_suspicious_ip() -> List[float]:
        return [
            _clamp(rng.gauss(6.0, 3.0), 1, 18),
            _clamp(rng.gauss(16.0, 7.0), 4, 45),
            _clamp(rng.gauss(3.2, 1.2), 1, 9),
            _clamp(rng.gauss(0.84, 0.10), 0.55, 1.0),
            _clamp(rng.gauss(0.76, 0.15), 0.4, 1.0),
            _clamp(rng.gauss(55.0, 20.0), 15, 130),
            _clamp(rng.gauss(9.0, 3.0), 3, 20),
            _clamp(rng.gauss(0.18, 0.12), 0.0, 0.55),
            _clamp(rng.gauss(0.55, 0.18), 0.2, 0.95),
            _clamp(rng.gauss(0.08, 0.07), 0.0, 0.3),
        ]

    def sample_unusual_access() -> List[float]:
        return [
            _clamp(rng.gauss(2.5, 1.8), 0, 9),
            _clamp(rng.gauss(14.0, 6.0), 3, 40),
            _clamp(rng.gauss(3.8, 1.4), 1, 10),
            _clamp(rng.gauss(0.45, 0.16), 0.15, 0.85),
            _clamp(rng.gauss(0.82, 0.12), 0.5, 1.0),
            _clamp(rng.gauss(115.0, 35.0), 45, 250),
            _clamp(rng.gauss(28.0, 8.0), 14, 65),
            _clamp(rng.gauss(0.22, 0.12), 0.0, 0.55),
            _clamp(rng.gauss(0.48, 0.18), 0.1, 0.9),
            _clamp(rng.gauss(0.10, 0.08), 0.0, 0.35),
        ]

    def sample_suspicious_request() -> List[float]:
        return [
            _clamp(rng.gauss(3.5, 2.2), 0, 14),
            _clamp(rng.gauss(18.0, 8.0), 3, 50),
            _clamp(rng.gauss(2.0, 1.0), 1, 6),
            _clamp(rng.gauss(0.52, 0.18), 0.2, 0.95),
            _clamp(rng.gauss(0.38, 0.18), 0.05, 0.85),
            _clamp(rng.gauss(95.0, 30.0), 30, 220),
            _clamp(rng.gauss(16.0, 5.0), 6, 35),
            _clamp(rng.gauss(0.82, 0.12), 0.5, 1.0),
            _clamp(rng.gauss(0.38, 0.16), 0.1, 0.8),
            _clamp(rng.gauss(0.12, 0.10), 0.0, 0.4),
        ]

    def sample_unknown_device() -> List[float]:
        return [
            _clamp(rng.gauss(1.0, 1.0), 0, 5),
            _clamp(rng.gauss(4.0, 2.5), 1, 15),
            _clamp(rng.gauss(2.2, 0.8), 1, 5),
            _clamp(rng.gauss(0.22, 0.12), 0.05, 0.6),
            _clamp(rng.gauss(0.58, 0.16), 0.25, 0.95),
            _clamp(rng.gauss(24.0, 10.0), 5, 65),
            _clamp(rng.gauss(6.0, 2.0), 2, 14),
            _clamp(rng.gauss(0.05, 0.05), 0.0, 0.25),
            _clamp(rng.gauss(0.88, 0.08), 0.65, 1.0),
            _clamp(rng.gauss(0.04, 0.04), 0.0, 0.18),
        ]

    def sample_abnormal_upload() -> List[float]:
        return [
            _clamp(rng.gauss(0.5, 0.8), 0, 4),
            _clamp(rng.gauss(3.0, 2.0), 1, 12),
            _clamp(rng.gauss(1.2, 0.5), 1, 3),
            _clamp(rng.gauss(0.12, 0.10), 0.02, 0.45),
            _clamp(rng.gauss(0.15, 0.12), 0.02, 0.50),
            _clamp(rng.gauss(22.0, 8.0), 5, 55),
            _clamp(rng.gauss(5.0, 2.0), 2, 12),
            _clamp(rng.gauss(0.38, 0.16), 0.10, 0.80),
            _clamp(rng.gauss(0.15, 0.12), 0.02, 0.50),
            _clamp(rng.gauss(0.88, 0.08), 0.65, 1.0),
        ]

    for _ in range(350):
        rows.append((sample_normal(), 0, "Normal Login"))
    for _ in range(50):
        rows.append((sample_bruteforce(), 1, "Brute-Force Login Attempts"))
    for _ in range(50):
        rows.append((sample_abnormal_login_freq(), 1, "Abnormal Login Frequency"))
    for _ in range(50):
        rows.append((sample_suspicious_ip(), 1, "Suspicious IP Activity"))
    for _ in range(50):
        rows.append((sample_unusual_access(), 1, "Unusual Access Pattern"))
    for _ in range(50):
        rows.append((sample_suspicious_request(), 1, "Suspicious Request Behaviour"))
    for _ in range(50):
        rows.append((sample_unknown_device(), 1, "Unknown Device Access"))
    for _ in range(50):
        rows.append((sample_abnormal_upload(), 1, "Abnormal File-Upload Activity"))

    rng.shuffle(rows)
    return rows


def _compute_stats(vectors: List[List[float]]) -> Tuple[List[float], List[float]]:
    n = len(vectors)
    dims = len(vectors[0])
    means = [sum(v[i] for v in vectors) / n for i in range(dims)]
    stds = []
    for i in range(dims):
        var = sum((v[i] - means[i]) ** 2 for v in vectors) / n
        stds.append(max(math.sqrt(var), 1e-4))
    return means, stds


def _standardize(vec: List[float], means: List[float], stds: List[float]) -> List[float]:
    return [(vec[i] - means[i]) / stds[i] for i in range(len(vec))]


def _compute_auc(scores: List[float], labels: List[int]) -> float:
    paired = sorted(zip(scores, labels), key=lambda x: x[0], reverse=True)
    pos = sum(labels)
    neg = len(labels) - pos
    if pos == 0 or neg == 0:
        return 1.0
    tp = fp = prev_tp = prev_fp = 0
    auc = 0.0
    for _score, y in paired:
        if y == 1:
            tp += 1
        else:
            fp += 1
            auc += (fp - prev_fp) * (tp + prev_tp) / 2.0
            prev_tp = tp
            prev_fp = fp
    return round(auc / (pos * neg), 4)


def train_and_save(output_path: str = ARTIFACT_PATH) -> Dict:
    dataset = _generate_dataset(seed=2026)
    split_idx = int(len(dataset) * 0.75)
    train_set = dataset[:split_idx]
    test_set = dataset[split_idx:]

    train_x = [row[0] for row in train_set]
    train_y = [row[1] for row in train_set]

    means, stds = _compute_stats(train_x)
    train_z = [_standardize(v, means, stds) for v in train_x]

    dims = len(FEATURE_NAMES)
    weights = [0.0] * dims
    bias = 0.0
    lr = 0.18
    l2 = 0.01
    epochs = 450
    n = len(train_z)

    for _ in range(epochs):
        grad_w = [0.0] * dims
        grad_b = 0.0
        for z, y in zip(train_z, train_y):
            pred = _sigmoid(bias + sum(weights[i] * z[i] for i in range(dims)))
            err = pred - y
            grad_b += err
            for i in range(dims):
                grad_w[i] += err * z[i]
        bias -= lr * (grad_b / n)
        for i in range(dims):
            weights[i] -= lr * ((grad_w[i] / n) + l2 * weights[i])

    cat_sums: Dict[str, List[float]] = {}
    cat_counts: Dict[str, int] = {}
    for x, _y, cat in train_set:
        z = _standardize(x, means, stds)
        if cat not in cat_sums:
            cat_sums[cat] = [0.0] * dims
            cat_counts[cat] = 0
        for i in range(dims):
            cat_sums[cat][i] += z[i]
        cat_counts[cat] += 1

    category_centroids = {
        cat: [round(cat_sums[cat][i] / cat_counts[cat], 5) for i in range(dims)]
        for cat in cat_sums
    }

    tp = fp = tn = fn = 0
    test_scores: List[float] = []
    test_labels: List[int] = []
    cat_correct = 0

    for x, y, cat in test_set:
        z = _standardize(x, means, stds)
        prob = _sigmoid(bias + sum(weights[i] * z[i] for i in range(dims)))
        pred = 1 if prob >= 0.5 else 0
        test_scores.append(prob)
        test_labels.append(y)
        if pred == 1 and y == 1:
            tp += 1
        elif pred == 1 and y == 0:
            fp += 1
        elif pred == 0 and y == 0:
            tn += 1
        else:
            fn += 1

        best_cat = min(
            category_centroids.keys(),
            key=lambda c: sum((z[i] - category_centroids[c][i]) ** 2 for i in range(dims)),
        )
        if best_cat == cat:
            cat_correct += 1

    total_test = len(test_set)
    accuracy = round((tp + tn) / total_test, 4)
    precision = round(tp / max(tp + fp, 1), 4)
    recall = round(tp / max(tp + fn, 1), 4)
    f1 = round(2 * precision * recall / max(precision + recall, 1e-9), 4)
    fpr = round(fp / max(fp + tn, 1), 4)
    roc_auc = _compute_auc(test_scores, test_labels)
    category_accuracy = round(cat_correct / total_test, 4)

    artifact = {
        "model_name": "Standardized Logistic Anomaly Classifier + Nearest-Centroid Categorizer (10-Feature)",
        "model_type": "LogisticRegression + StandardizedPrototype",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "feature_names": FEATURE_NAMES,
        "feature_labels": FEATURE_LABELS,
        "scaler": {
            "means": [round(m, 5) for m in means],
            "stds": [round(s, 5) for s in stds],
        },
        "logistic_regression": {
            "weights": [round(w, 5) for w in weights],
            "bias": round(bias, 5),
            "l2_regularization": l2,
            "epochs": epochs,
        },
        "category_centroids": category_centroids,
        "metrics": {
            "train_samples": len(train_set),
            "test_samples": total_test,
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "false_positive_rate": fpr,
            "roc_auc": roc_auc,
            "category_accuracy": category_accuracy,
            "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        },
    }

    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(artifact, fh, indent=2)

    return artifact


if __name__ == "__main__":
    art = train_and_save()
    print(json.dumps(art["metrics"], indent=2))
