"""HTTP API for real-time scoring, rule administration, and simulations."""

import math
import time
import uuid
from typing import Annotated

from micronaut.http import HttpResponse
from micronaut.http.annotation import Body, Controller, Get, Post

from .domain import RuleOverrides, SimulateRequest, Transaction
from .scoring_service import SERVICE_VERSION, ScoringService, scored_to_dict
from .simulation_service import SimulationService

SERVICE_NAME = "pyronaut-fraud-engine"
MIB = 1024.0 * 1024.0


def _bad_request(message: str) -> HttpResponse:
    return HttpResponse.badRequest(
        {"error": "invalid_request", "message": message}
    )


def _validated_transaction(tx: Transaction) -> Transaction:
    """Normalize a request body and reject values the scoring engine cannot use."""

    account_id = (tx.account_id or "").strip()
    if not account_id:
        raise ValueError("account_id must not be blank")

    currency = (tx.currency or "").strip().upper()
    if not currency:
        raise ValueError("currency must not be blank")

    if not math.isfinite(tx.amount):
        raise ValueError("amount must be a finite number")
    if tx.amount < 0.0:
        raise ValueError("amount must not be negative")

    if (tx.lat is None) != (tx.lon is None):
        raise ValueError("lat and lon must be provided together")
    if tx.lat is not None and tx.lon is not None:
        if not math.isfinite(tx.lat) or not math.isfinite(tx.lon):
            raise ValueError("lat and lon must be finite numbers")
        if tx.lat < -90.0 or tx.lat > 90.0:
            raise ValueError("lat must be between -90 and 90")
        if tx.lon < -180.0 or tx.lon > 180.0:
            raise ValueError("lon must be between -180 and 180")

    if tx.timestamp is not None:
        if not math.isfinite(tx.timestamp) or tx.timestamp <= 0.0:
            raise ValueError("timestamp must be a positive epoch-seconds value")

    tx_id = (tx.tx_id or "").strip() or f"tx_{uuid.uuid4().hex[:16]}"
    return Transaction(
        tx_id=tx_id,
        account_id=account_id,
        amount=float(tx.amount),
        card_hash=(tx.card_hash or "").strip(),
        currency=currency,
        merchant_category=(tx.merchant_category or "retail").strip().lower()
        or "retail",
        ip=(tx.ip or "").strip(),
        country=(tx.country or "US").strip().upper() or "US",
        lat=tx.lat,
        lon=tx.lon,
        timestamp=tx.timestamp,
    )


def _runtime_snapshot() -> dict[str, object]:
    """Heap and CPU facts that make JVM-vs-native benchmark runs comparable."""

    try:
        import java

        runtime = java.type("java.lang.Runtime").getRuntime()
        system = java.type("java.lang.System")
        total_bytes = int(runtime.totalMemory())
        free_bytes = int(runtime.freeMemory())
        max_bytes = int(runtime.maxMemory())
        image = system.getProperty("org.graalvm.nativeimage.imagecode")
        return {
            "kind": "native" if image else "jvm",
            "available_processors": int(runtime.availableProcessors()),
            "heap_used_mb": round((total_bytes - free_bytes) / MIB, 2),
            "heap_committed_mb": round(total_bytes / MIB, 2),
            "heap_max_mb": round(max_bytes / MIB, 2),
            "java_version": system.getProperty("java.version"),
        }
    except Exception:  # pragma: no cover - only when running outside GraalPy
        return {}


@Controller("/api/v1")
class FraudApiController:
    """The scoring pipeline, rules, stats, and simulator endpoints."""

    def __init__(
        self,
        scoring: ScoringService,
        simulation: SimulationService,
    ) -> None:
        self._scoring = scoring
        self._simulation = simulation

    # ------------------------------------------------------------------ scoring

    @Post("/transactions/score")
    def score_transaction(
        self, tx: Annotated[Transaction, Body]
    ) -> HttpResponse:
        try:
            normalized = _validated_transaction(tx)
        except ValueError as exc:
            return _bad_request(str(exc))
        scored = self._scoring.score(normalized)
        return HttpResponse.ok(scored_to_dict(scored))

    # -------------------------------------------------------------------- rules

    @Get("/rules")
    def get_rules(self) -> HttpResponse:
        return HttpResponse.ok(self._scoring.rules_snapshot())

    @Post("/rules/reload")
    def reload_rules(
        self, overrides: Annotated[RuleOverrides, Body]
    ) -> HttpResponse:
        try:
            snapshot = self._scoring.reload_rules(overrides)
        except ValueError as exc:
            return _bad_request(str(exc))
        return HttpResponse.ok(snapshot)

    # -------------------------------------------------------------------- stats

    @Get("/stats")
    def get_stats(self) -> HttpResponse:
        payload = self._scoring.stats()
        payload["runtime"] = _runtime_snapshot()
        return HttpResponse.ok(payload)

    # ----------------------------------------------------------------- simulate

    @Post("/simulate")
    def simulate(
        self, request: Annotated[SimulateRequest, Body]
    ) -> HttpResponse:
        try:
            summary = self._simulation.run(request)
        except ValueError as exc:
            return _bad_request(str(exc))
        return HttpResponse.ok(summary)


@Controller
class ServiceInfoController:
    """Liveness and service metadata for demos and orchestration."""

    def __init__(self, scoring: ScoringService) -> None:
        self._scoring = scoring

    @Get("/")
    def index(self) -> HttpResponse:
        return HttpResponse.ok(
            {
                "service": SERVICE_NAME,
                "version": SERVICE_VERSION,
                "docs": "/health, /api/v1/rules, /api/v1/stats, "
                "/api/v1/transactions/score, /api/v1/simulate, /ws/alerts",
            }
        )

    @Get("/health")
    def health(self) -> HttpResponse:
        rules = self._scoring.rules_snapshot()
        return HttpResponse.ok(
            {
                "status": "UP",
                "service": SERVICE_NAME,
                "version": SERVICE_VERSION,
                "model_version": rules["version"],
                "time": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                ),
                "runtime": _runtime_snapshot(),
                "features": {
                    "in_process_python_scoring": True,
                    "sliding_windows": ["1m", "5m", "1h"],
                    "cache_backend": self._scoring.cache_backend(),
                    "caffeine_cache": self._scoring.cache_backend() == "caffeine",
                    "websocket_alerts": "/ws/alerts",
                    "hot_rule_reload": True,
                },
            }
        )
