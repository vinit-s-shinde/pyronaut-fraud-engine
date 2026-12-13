"""HTTP integration tests for the scoring, rules, stats, and simulate APIs."""

import pytest
import requests
from pyronaut.test import MicronautTest, micronaut_test_fixture


@pytest.fixture
def app_context(request):
    fixture = micronaut_test_fixture(
        request, MicronautTest(environments=["test"], transactional=False)
    )
    yield fixture
    fixture.stop()


@pytest.fixture
def http(app_context):
    return requests.with_context(app_context)


def transaction(**overrides) -> dict:
    payload = {
        "tx_id": "api-tx-1",
        "account_id": "acct_api_1",
        "amount": 42.5,
        "card_hash": "card_api_1",
        "currency": "USD",
        "merchant_category": "grocery",
        "ip": "192.0.2.44",
        "country": "US",
        "lat": 40.7128,
        "lon": -74.0060,
    }
    payload.update(overrides)
    return payload


def test_health_and_root(http):
    health = http.get("/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "UP"
    assert body["service"] == "pyronaut-fraud-engine"
    assert body["model_version"].startswith("pyronaut-risk-")
    assert body["features"]["in_process_python_scoring"] is True
    assert body["runtime"]["kind"] in ("jvm", "native")

    root = http.get("/")
    assert root.status_code == 200
    assert "/api/v1/simulate" in root.json()["docs"]


def test_normal_transaction_is_allowed(http):
    response = http.post("/api/v1/transactions/score", json=transaction())

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "ALLOW"
    assert body["risk_score"] <= 8
    assert body["account_id"] == "acct_api_1"
    assert body["tx_id"] == "api-tx-1"
    assert body["model_version"].startswith("pyronaut-risk-")
    assert isinstance(body["reasons"], list)
    assert body["features"]["tx_count_1m"] == 1
    assert body["timings_us"]["window_extraction"] >= 0
    assert body["timings_us"]["python_scoring"] >= 0


def test_blank_tx_id_is_generated(http):
    response = http.post(
        "/api/v1/transactions/score", json=transaction(tx_id="")
    )

    assert response.status_code == 200
    assert response.json()["tx_id"].startswith("tx_")


def test_blocklisted_account_is_blocked(http):
    response = http.post(
        "/api/v1/transactions/score",
        json=transaction(account_id="acct_blocked_001"),
    )

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "BLOCK"
    assert body["risk_score"] == 100
    assert body["reasons"][0]["rule"] == "blocklist"


def test_velocity_burst_escalates_to_block(http):
    decisions = []
    for index in range(13):
        response = http.post(
            "/api/v1/transactions/score",
            json=transaction(
                tx_id=f"velocity-{index}",
                account_id="acct_api_velocity",
                amount=1.25,
                card_hash="card_api_velocity",
                ip="192.0.2.90",
                merchant_category="retail",
            ),
        )
        assert response.status_code == 200
        decisions.append(response.json())

    assert decisions[-1]["decision"] == "BLOCK"
    assert "velocity_burst" in [
        reason["rule"] for reason in decisions[-1]["reasons"]
    ]
    assert decisions[-1]["features"]["tx_count_1m"] > 5


@pytest.mark.parametrize(
    "payload",
    [
        transaction(account_id=""),
        transaction(account_id="   "),
        transaction(amount=-0.01),
        transaction(currency=""),
        transaction(lat=40.0, lon=None),
        transaction(lat=120.0),
        transaction(lon=-181.0),
        transaction(timestamp=0),
    ],
)
def test_invalid_transactions_return_400(http, payload):
    response = http.post("/api/v1/transactions/score", json=payload)

    assert response.status_code == 400
    body = response.json()
    assert body["error"] == "invalid_request"
    assert body["message"]


def test_rules_get_reload_and_reset(http):
    rules = http.get("/api/v1/rules")
    assert rules.status_code == 200
    body = rules.json()
    assert len(body["rules"]) == 8
    assert body["thresholds"]["velocity_count_1m"] == 12

    reloaded = http.post(
        "/api/v1/rules/reload",
        json={"velocity_count_1m": 20, "velocity_micro_count_1m": 10},
    )
    assert reloaded.status_code == 200
    assert reloaded.json()["thresholds"]["velocity_count_1m"] == 20
    assert reloaded.json()["thresholds"]["velocity_micro_count_1m"] == 10

    invalid = http.post(
        "/api/v1/rules/reload", json={"challenge_threshold": 90}
    )
    assert invalid.status_code == 400
    assert "challenge_threshold" in invalid.json()["message"]

    reset = http.post(
        "/api/v1/rules/reload", json={"reset_to_defaults": True}
    )
    assert reset.status_code == 200
    assert reset.json()["thresholds"]["velocity_count_1m"] == 12


def test_stats_report_windows_cache_rules_and_latency(http):
    for index in range(3):
        response = http.post(
            "/api/v1/transactions/score",
            json=transaction(
                tx_id=f"stats-{index}",
                account_id=f"acct_stats_{index}",
                ip=f"198.51.100.{index + 1}",
            ),
        )
        assert response.status_code == 200

    stats = http.get("/api/v1/stats")
    assert stats.status_code == 200
    body = stats.json()

    assert body["total_scored"] >= 3
    assert sum(body["decisions"].values()) >= 3
    assert body["windows"]["active_accounts"] >= 3
    assert body["windows"]["tracked_events"] >= 3
    assert body["cache"]["account_profiles"]["estimated_size"] >= 3
    assert body["cache"]["backend"] in ("caffeine", "python-ttl")
    assert body["rules"]["version"].startswith("pyronaut-risk-")
    assert body["maintenance"]["runs"] >= 0
    assert body["latency_us"]["p50"] >= 0
    assert body["uptime_seconds"] > 0
    assert body["runtime"]["kind"] in ("jvm", "native")


def test_simulate_reports_accurate_detection(http):
    response = http.post(
        "/api/v1/simulate",
        json={
            "count": 150,
            "fraud_ratio": 0.15,
            "seed": 7,
            "reset_windows": True,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["scored_events"] > body["requested_count"]
    assert body["warmup_events"] > 0
    assert body["labeled_fraud_events"] > 0
    assert body["labeled_normal_events"] > 0
    assert sum(body["decisions"].values()) == (
        body["labeled_fraud_events"] + body["labeled_normal_events"]
    )

    assert body["event_level"]["precision"] >= 0.85
    assert body["event_level"]["recall"] >= 0.5
    assert body["event_level"]["accuracy"] >= 0.8
    assert body["burst_level"]["fraud_bursts"] > 0
    assert body["burst_level"]["recall"] >= 0.95
    assert body["normal_flagged"] <= body["labeled_normal_events"] * 0.05
    assert body["throughput_rps"] > 0
    assert body["latency_us"]["total"]["p99"] >= 0

    for fraud_type in ("velocity_burst", "impossible_travel", "amount_spike"):
        entry = body["by_fraud_type"][fraud_type]
        assert entry["events"] > 0
        assert entry["recall"] > 0


def test_two_simulations_with_the_same_seed_match(http):
    request_body = {
        "count": 80,
        "fraud_ratio": 0.2,
        "seed": 19,
        "reset_windows": True,
    }
    first = http.post("/api/v1/simulate", json=request_body)
    second = http.post("/api/v1/simulate", json=request_body)

    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["decisions"] == second.json()["decisions"]
    assert (
        first.json()["confusion_matrix"]
        == second.json()["confusion_matrix"]
    )
    assert first.json()["generated_events"] == second.json()["generated_events"]


@pytest.mark.parametrize(
    "payload",
    [
        {"count": 0},
        {"count": 5001},
        {"fraud_ratio": -0.1},
        {"fraud_ratio": 1.5},
    ],
)
def test_invalid_simulation_requests_return_400(http, payload):
    response = http.post("/api/v1/simulate", json=payload)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"
