"""End-to-end WebSocket test for the real-time alert feed."""

import json
from time import sleep

import pytest
import requests
from micronaut.context.annotation import Requires
from micronaut.runtime.server import EmbeddedServer
from micronaut.websocket import WebSocketClient
from micronaut.websocket.annotation import ClientWebSocket, OnMessage
from pyronaut.test import MicronautTest, micronaut_test_fixture
from reactor.core.publisher import Flux

SPEC_NAME = "AlertSocketTest"


@Requires(property="spec.name", value=SPEC_NAME)
@ClientWebSocket("/ws/alerts")
class AlertsClient:

    def __init__(self):
        self.messages: list[str] = []

    @OnMessage
    def on_message(self, message: str) -> None:
        self.messages.append(message)

    def send(self, message: str) -> None:
        ...

    def close(self) -> None:
        ...


@pytest.fixture
def websocket_context(request):
    fixture = micronaut_test_fixture(
        request,
        MicronautTest(
            transactional=False, properties={"spec.name": SPEC_NAME}
        ),
    )
    yield fixture
    fixture.stop()


@pytest.fixture
def websocket_client(websocket_context):
    server = websocket_context[EmbeddedServer]
    client = server.getApplicationContext().createBean(
        WebSocketClient, server.getURI()
    )
    yield client
    client.close()


def await_condition(condition) -> None:
    for _ in range(100):
        if condition():
            return
        sleep(0.05)
    assert condition()


def connect(websocket_client) -> AlertsClient:
    client = Flux.from_(
        websocket_client.connect(AlertsClient, {})
    ).blockFirst()
    assert client is not None
    return client


def blocked_transaction() -> dict:
    return {
        "tx_id": "ws-tx-1",
        "account_id": "acct_blocked_001",
        "amount": 900.0,
        "card_hash": "card_ws_1",
        "currency": "USD",
        "merchant_category": "crypto",
        "ip": "192.0.2.77",
        "country": "US",
        "lat": 40.7128,
        "lon": -74.0060,
    }


def test_alert_feed_welcomes_clients_and_broadcasts_blocks(
    websocket_context, websocket_client
):
    http = requests.with_context(websocket_context)
    watcher = connect(websocket_client)

    await_condition(
        lambda: any('"type":"welcome"' in message for message in watcher.messages)
    )

    response = http.post(
        "/api/v1/transactions/score", json=blocked_transaction()
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"

    await_condition(
        lambda: any(
            '"type":"fraud_alert"' in message for message in watcher.messages
        )
    )
    alerts = [
        json.loads(message)
        for message in watcher.messages
        if '"type":"fraud_alert"' in message
    ]
    assert alerts
    assert alerts[0]["decision"] == "BLOCK"
    assert alerts[0]["account_id"] == "acct_blocked_001"
    assert alerts[0]["risk_score"] == 100
    assert alerts[0]["reasons"][0]["rule"] == "blocklist"

    watcher.send("ping")
    await_condition(lambda: '{"type":"pong"}' in watcher.messages)
    watcher.close()
