"""Application service that joins Java-owned windows, caches, and Python rules."""

import time
from dataclasses import dataclass
from datetime import datetime, timezone

from jakarta.inject import Singleton

from .alerts import AlertBroadcaster
from .cache import RiskProfileCache
from .domain import (
    RuleHit,
    RuleOverrides,
    ScoreOutcome,
    Transaction,
)
from .maintenance import WindowMaintenance
from .metrics import MetricsCollector
from .rules import MODEL_VERSION, RiskScoringEngine, ScoringContext
from .window_store import SlidingWindowStore

SERVICE_VERSION = "1.0.0"


@dataclass
class ScoredTransaction:
    """A score plus the latency breakdown for one transaction."""

    outcome: ScoreOutcome
    window_us: int
    score_us: int
    total_us: int
    blocklist_reason: str | None = None


@Singleton
class ScoringService:
    """The single in-process path used by HTTP ingestion, simulations, and tests."""

    def __init__(
        self,
        store: SlidingWindowStore,
        cache: RiskProfileCache,
        scorer: RiskScoringEngine,
        metrics: MetricsCollector,
        alerts: AlertBroadcaster,
        maintenance: WindowMaintenance,
    ) -> None:
        self._store = store
        self._cache = cache
        self._scorer = scorer
        self._metrics = metrics
        self._alerts = alerts
        self._maintenance = maintenance

    def score(self, tx: Transaction) -> ScoredTransaction:
        started = time.perf_counter_ns()
        features = self._store.record_and_extract(tx)
        window_us = (time.perf_counter_ns() - started) // 1000

        scoring_started = time.perf_counter_ns()
        profile = self._cache.get_account_profile(tx.account_id)
        merchant_weight = self._cache.merchant_weight(tx.merchant_category)
        block_reason = self._cache.block_reason(
            tx.account_id, tx.card_hash, tx.ip
        )
        event_ts = tx.timestamp if tx.timestamp is not None else time.time()
        context = ScoringContext(
            account_profile=profile,
            merchant_weight=merchant_weight,
            hour_utc=time.gmtime(event_ts).tm_hour,
        )

        if block_reason is not None:
            outcome = ScoreOutcome(
                tx_id=tx.tx_id,
                account_id=tx.account_id,
                risk_score=100,
                decision="BLOCK",
                reasons=[
                    RuleHit(
                        code="blocklist",
                        name="Blocklisted entity",
                        weight=100,
                        detail=block_reason,
                    )
                ],
                model_version=MODEL_VERSION,
                scored_at=time.time(),
                features=features,
            )
        else:
            outcome = self._scorer.evaluate(tx, features, context)
        score_us = (time.perf_counter_ns() - scoring_started) // 1000
        total_us = (time.perf_counter_ns() - started) // 1000

        self._metrics.record_score(
            outcome.decision,
            total_us,
            window_us,
            score_us,
            [hit.code for hit in outcome.reasons],
        )
        self._alerts.publish(outcome)

        return ScoredTransaction(
            outcome=outcome,
            window_us=window_us,
            score_us=score_us,
            total_us=total_us,
            blocklist_reason=block_reason,
        )

    def score_many(self, transactions: list[Transaction]) -> list[ScoredTransaction]:
        return [self.score(tx) for tx in transactions]

    def reset_windows(self) -> None:
        self._store.reset()

    def rules_snapshot(self) -> dict[str, object]:
        return self._scorer.snapshot()

    def cache_backend(self) -> str:
        """``caffeine`` on the JVM, or ``python-ttl`` in a pristine native image."""

        return self._cache.backend

    def reload_rules(self, overrides: RuleOverrides) -> dict[str, object]:
        return self._scorer.reload(overrides)

    def stats(self) -> dict[str, object]:
        snapshot = self._metrics.snapshot()
        rules = self._scorer.snapshot()
        snapshot["windows"] = self._store.snapshot()
        snapshot["cache"] = self._cache.snapshot()
        snapshot["maintenance"] = self._maintenance.snapshot()
        snapshot["rules"] = {
            "version": rules["version"],
            "updated_at": rules["updated_at"],
            "challenge_threshold": rules["decisions"]["challenge_at_or_above"],
            "block_threshold": rules["decisions"]["block_at_or_above"],
        }
        snapshot["service_version"] = SERVICE_VERSION
        return snapshot


def scored_to_dict(scored: ScoredTransaction) -> dict[str, object]:
    outcome = scored.outcome
    return {
        "tx_id": outcome.tx_id,
        "account_id": outcome.account_id,
        "decision": outcome.decision,
        "risk_score": outcome.risk_score,
        "reasons": [
            {
                "rule": hit.code,
                "name": hit.name,
                "weight": hit.weight,
                "detail": hit.detail,
            }
            for hit in outcome.reasons
        ],
        "features": outcome.features.to_dict(),
        "model_version": outcome.model_version,
        "scored_at": datetime.fromtimestamp(
            outcome.scored_at, timezone.utc
        ).isoformat(),
        "latency_us": scored.total_us,
        "timings_us": {
            "window_extraction": scored.window_us,
            "python_scoring": scored.score_us,
        },
    }
