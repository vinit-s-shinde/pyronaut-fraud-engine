"""Real-time WebSocket alert fan-out for CHALLENGE and BLOCK decisions."""

import json
import logging
import time

from jakarta.inject import Singleton
from micronaut.websocket import WebSocketBroadcaster

from .domain import ScoreOutcome
from .metrics import MetricsCollector

logger = logging.getLogger(__name__)


@Singleton
class AlertBroadcaster:
    """Broadcasts risk alerts to every dashboard connected to ``/ws/alerts``."""

    def __init__(
        self,
        broadcaster: WebSocketBroadcaster,
        metrics: MetricsCollector,
    ) -> None:
        self._broadcaster = broadcaster
        self._metrics = metrics

    def publish(self, outcome: ScoreOutcome) -> None:
        if outcome.decision == "ALLOW":
            return
        payload = {
            "type": "fraud_alert",
            "tx_id": outcome.tx_id,
            "account_id": outcome.account_id,
            "decision": outcome.decision,
            "risk_score": outcome.risk_score,
            "model_version": outcome.model_version,
            "reasons": [
                {
                    "rule": hit.code,
                    "name": hit.name,
                    "weight": hit.weight,
                    "detail": hit.detail,
                }
                for hit in outcome.reasons
            ],
            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(outcome.scored_at)
            ),
        }
        try:
            self._broadcaster.broadcastSync(
                json.dumps(payload, separators=(",", ":"))
            )
            self._metrics.record_alert()
        except Exception as exc:  # pragma: no cover - defensive boundary
            logger.warning("Unable to broadcast fraud alert: %s", exc)
