"""Micronaut WebSocket endpoint for the live fraud-alert dashboard."""

import json
import logging
import time

from micronaut.websocket import WebSocketSession
from micronaut.websocket.annotation import (
    OnClose,
    OnMessage,
    OnOpen,
    ServerWebSocket,
)

from .metrics import MetricsCollector

logger = logging.getLogger(__name__)


@ServerWebSocket("/ws/alerts")
class AlertSocket:
    """Pushes live alert frames to connected dashboards.

    ``@ServerWebSocket`` is a singleton stereotype in Micronaut, so the
    connection counters on the injected metrics bean are application-wide.
    """

    def __init__(self, metrics: MetricsCollector) -> None:
        self._metrics = metrics

    @OnOpen
    def on_open(self, session: WebSocketSession) -> None:
        self._metrics.websocket_opened()
        try:
            session.sendSync(
                json.dumps(
                    {
                        "type": "welcome",
                        "channel": "/ws/alerts",
                        "message": "Connected to the Pyronaut fraud alert feed",
                        "timestamp": time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                        ),
                    },
                    separators=(",", ":"),
                )
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            logger.warning("Unable to send WebSocket welcome frame: %s", exc)

    @OnMessage
    def on_message(self, message: str, session: WebSocketSession) -> None:
        if (message or "").strip().lower() == "ping":
            try:
                session.sendSync('{"type":"pong"}')
            except Exception as exc:  # pragma: no cover - defensive boundary
                logger.warning("Unable to send WebSocket pong: %s", exc)

    @OnClose
    def on_close(self, session: WebSocketSession) -> None:
        self._metrics.websocket_closed()
