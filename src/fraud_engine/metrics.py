"""In-memory metrics for throughput, decisions, and scoring latency."""

import threading
import time
from collections import deque

from jakarta.inject import Singleton

MAX_LATENCY_SAMPLES = 50_000


def _percentile(sorted_values: list[int], percentile: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    index = round((percentile / 100.0) * (len(sorted_values) - 1))
    return float(sorted_values[max(0, min(index, len(sorted_values) - 1))])


@Singleton
class MetricsCollector:
    """Thread-safe counters and latency reservoirs for ``GET /api/v1/stats``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_at = time.time()
        self._total_scored = 0
        self._allow = 0
        self._challenge = 0
        self._block = 0
        self._alerts_sent = 0
        self._websocket_connections = 0
        self._websocket_peak = 0
        self._rule_hits: dict[str, int] = {}
        self._latency_us: deque[int] = deque(maxlen=MAX_LATENCY_SAMPLES)
        self._window_us: deque[int] = deque(maxlen=MAX_LATENCY_SAMPLES)
        self._score_us: deque[int] = deque(maxlen=MAX_LATENCY_SAMPLES)

    def record_score(
        self,
        decision: str,
        latency_us: int,
        window_us: int,
        score_us: int,
        rule_codes: list[str],
    ) -> None:
        with self._lock:
            self._total_scored += 1
            if decision == "ALLOW":
                self._allow += 1
            elif decision == "CHALLENGE":
                self._challenge += 1
            else:
                self._block += 1
            self._latency_us.append(max(0, latency_us))
            self._window_us.append(max(0, window_us))
            self._score_us.append(max(0, score_us))
            for code in rule_codes:
                self._rule_hits[code] = self._rule_hits.get(code, 0) + 1

    def record_alert(self) -> None:
        with self._lock:
            self._alerts_sent += 1

    def websocket_opened(self) -> None:
        with self._lock:
            self._websocket_connections += 1
            self._websocket_peak = max(
                self._websocket_peak, self._websocket_connections
            )

    def websocket_closed(self) -> None:
        with self._lock:
            self._websocket_connections = max(
                0, self._websocket_connections - 1
            )

    @staticmethod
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

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            latency = list(self._latency_us)
            window = list(self._window_us)
            scoring = list(self._score_us)
            uptime = max(0.001, time.time() - self._started_at)
            total = self._total_scored
            return {
                "total_scored": total,
                "decisions": {
                    "allow": self._allow,
                    "challenge": self._challenge,
                    "block": self._block,
                },
                "alerts_sent": self._alerts_sent,
                "websocket_connections": self._websocket_connections,
                "websocket_peak": self._websocket_peak,
                "rule_hits": dict(self._rule_hits),
                "latency_us": self._latency_view(latency),
                "window_extraction_us": self._latency_view(window),
                "python_scoring_us": self._latency_view(scoring),
                "uptime_seconds": round(uptime, 3),
                "avg_throughput_rps": round(total / uptime, 3),
            }

    def reset(self) -> None:
        with self._lock:
            self._started_at = time.time()
            self._total_scored = 0
            self._allow = 0
            self._challenge = 0
            self._block = 0
            self._alerts_sent = 0
            self._rule_hits.clear()
            self._latency_us.clear()
            self._window_us.clear()
            self._score_us.clear()
