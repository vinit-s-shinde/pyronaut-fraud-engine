"""Runs labeled synthetic streams through the real scoring pipeline.

The simulator exercises the exact same in-process path as live HTTP traffic:
Java-backed windows, Caffeine caches, and Python rules. Only the accuracy
bookkeeping is simulation-specific.
"""

import math
import time

from jakarta.inject import Singleton

from .domain import SimulateRequest
from .scoring_service import ScoredTransaction, ScoringService
from .simulator import FRAUD_TYPES, SyntheticTransaction, generate_stream
from .window_store import SlidingWindowStore

MAX_SIMULATED_TRANSACTIONS = 5000


def _percentile(sorted_values: list[int], percentile: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    index = round((percentile / 100.0) * (len(sorted_values) - 1))
    return float(sorted_values[max(0, min(index, len(sorted_values) - 1))])


def _latency_view(samples: list[int]) -> dict[str, float]:
    if not samples:
        return {"p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0, "mean": 0.0}
    ordered = sorted(samples)
    return {
        "p50": round(_percentile(ordered, 50), 2),
        "p95": round(_percentile(ordered, 95), 2),
        "p99": round(_percentile(ordered, 99), 2),
        "max": float(ordered[-1]),
        "mean": round(sum(ordered) / len(ordered), 2),
    }


def _ratio(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 4)


def _mean(values: list[int]) -> float:
    if not values:
        return 0.0
    return round(sum(values) / len(values), 2)


def _bucket(score: int) -> str:
    index = min(10, max(0, score) // 10)
    if index == 10:
        return "100"
    return f"{index * 10}-{index * 10 + 9}"


@Singleton
class SimulationService:
    """Scores a deterministic, labeled fraud stream and reports detection quality."""

    def __init__(
        self,
        scoring: ScoringService,
        store: SlidingWindowStore,
    ) -> None:
        self._scoring = scoring
        self._store = store
        self._runs = 0
        self._last_summary: dict[str, object] | None = None

    def run(self, request: SimulateRequest) -> dict[str, object]:
        if request.count < 1 or request.count > MAX_SIMULATED_TRANSACTIONS:
            raise ValueError(
                f"count must be between 1 and {MAX_SIMULATED_TRANSACTIONS}"
            )
        if not math.isfinite(request.fraud_ratio):
            raise ValueError("fraud_ratio must be a finite number")
        if request.fraud_ratio < 0.0 or request.fraud_ratio > 0.95:
            raise ValueError("fraud_ratio must be between 0.0 and 0.95")
        if request.reset_windows:
            self._store.reset()

        stream = generate_stream(
            count=request.count,
            fraud_ratio=request.fraud_ratio,
            seed=request.seed,
        )

        started = time.perf_counter_ns()
        results: list[tuple[SyntheticTransaction, ScoredTransaction]] = []
        for item in stream:
            results.append((item, self._scoring.score(item.transaction)))
        elapsed_us = (time.perf_counter_ns() - started) // 1000
        elapsed_seconds = max(1e-9, elapsed_us / 1_000_000.0)

        counted = [(item, scored) for item, scored in results if item.counted]
        warmup = [(item, scored) for item, scored in results if not item.counted]

        true_positive = 0
        false_positive = 0
        true_negative = 0
        false_negative = 0
        decisions = {"allow": 0, "challenge": 0, "block": 0}
        scores_by_class: dict[str, list[int]] = {"fraud": [], "normal": []}
        histogram: dict[str, int] = {}
        by_type: dict[str, dict[str, float | int]] = {}
        type_totals: dict[str, list[int]] = {
            fraud_type: [0, 0] for fraud_type in FRAUD_TYPES
        }
        normal_flagged = 0

        for item, scored in counted:
            outcome = scored.outcome
            flagged = outcome.decision != "ALLOW"
            if outcome.decision == "BLOCK":
                decisions["block"] += 1
            elif outcome.decision == "CHALLENGE":
                decisions["challenge"] += 1
            else:
                decisions["allow"] += 1

            bucket = _bucket(outcome.risk_score)
            histogram[bucket] = histogram.get(bucket, 0) + 1

            label = "fraud" if item.is_fraud else "normal"
            scores_by_class[label].append(outcome.risk_score)
            if item.is_fraud:
                type_totals[item.fraud_type][0] += 1
                if flagged:
                    type_totals[item.fraud_type][1] += 1
            elif flagged:
                normal_flagged += 1

            if item.is_fraud:
                if flagged:
                    true_positive += 1
                else:
                    false_negative += 1
            else:
                if flagged:
                    false_positive += 1
                else:
                    true_negative += 1

        for type_key, totals in type_totals.items():
            events, detected = totals
            by_type[type_key] = {
                "events": events,
                "detected": detected,
                "recall": _ratio(detected, events),
            }

        bursts: dict[str, list[int]] = {}
        for item, scored in counted:
            if not item.burst_id:
                continue
            entry = bursts.setdefault(item.burst_id, [0, 0])
            entry[0] += 1
            if scored.outcome.decision != "ALLOW":
                entry[1] += 1
        detected_bursts = sum(
            1 for events, detected in bursts.values() if detected > 0
        )

        latency_samples = [scored.total_us for _, scored in results]
        window_samples = [scored.window_us for _, scored in results]
        scoring_samples = [scored.score_us for _, scored in results]

        summary: dict[str, object] = {
            "seed": request.seed,
            "requested_count": request.count,
            "fraud_ratio": request.fraud_ratio,
            "reset_windows": request.reset_windows,
            "generated_events": len(stream),
            "warmup_events": len(warmup),
            "scored_events": len(results),
            "labeled_normal_events": sum(
                1 for item, _ in counted if not item.is_fraud
            ),
            "labeled_fraud_events": sum(
                1 for item, _ in counted if item.is_fraud
            ),
            "elapsed_ms": round(elapsed_us / 1000.0, 3),
            "throughput_rps": round(len(results) / elapsed_seconds, 2),
            "decisions": decisions,
            "confusion_matrix": {
                "true_positive": true_positive,
                "false_positive": false_positive,
                "true_negative": true_negative,
                "false_negative": false_negative,
            },
            "event_level": {
                "precision": _ratio(true_positive, true_positive + false_positive),
                "recall": _ratio(true_positive, true_positive + false_negative),
                "f1": _ratio(
                    2 * true_positive,
                    2 * true_positive + false_positive + false_negative,
                ),
                "accuracy": _ratio(
                    true_positive + true_negative, len(counted)
                ),
                "false_positive_rate": _ratio(
                    false_positive, false_positive + true_negative
                ),
            },
            "burst_level": {
                "fraud_bursts": len(bursts),
                "detected_bursts": detected_bursts,
                "recall": _ratio(detected_bursts, len(bursts)),
            },
            "by_fraud_type": by_type,
            "normal_flagged": normal_flagged,
            "risk_score": {
                "fraud_mean": _mean(scores_by_class["fraud"]),
                "normal_mean": _mean(scores_by_class["normal"]),
                "fraud_max": (
                    max(scores_by_class["fraud"])
                    if scores_by_class["fraud"]
                    else 0
                ),
                "normal_max": (
                    max(scores_by_class["normal"])
                    if scores_by_class["normal"]
                    else 0
                ),
            },
            "score_histogram": {
                key: histogram[key] for key in sorted(histogram)
            },
            "latency_us": {
                "total": _latency_view(latency_samples),
                "window_extraction": _latency_view(window_samples),
                "python_scoring": _latency_view(scoring_samples),
            },
        }

        self._runs += 1
        self._last_summary = summary
        return summary

    def snapshot(self) -> dict[str, object]:
        return {
            "runs": self._runs,
            "last_summary": self._last_summary,
        }
