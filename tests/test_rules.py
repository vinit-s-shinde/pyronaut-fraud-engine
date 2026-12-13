"""Unit tests for every Python risk rule and hot-reload validation."""

import pytest

from fraud_engine.domain import (
    AccountProfile,
    RuleOverrides,
    Transaction,
    WindowFeatures,
)
from fraud_engine.rules import RiskScoringEngine, ScoringContext


def make_tx(
    amount: float = 50.0,
    merchant: str = "retail",
    country: str = "US",
    ip: str = "198.51.100.7",
) -> Transaction:
    return Transaction(
        tx_id="tx-rule-test",
        account_id="acct_rule_test",
        amount=amount,
        card_hash="card_rule_test",
        currency="USD",
        merchant_category=merchant,
        ip=ip,
        country=country,
        lat=40.7128,
        lon=-74.0060,
        timestamp=10_000.0,
    )


def make_context(
    hour: int = 12, merchant_weight: float = 1.0
) -> ScoringContext:
    return ScoringContext(
        account_profile=AccountProfile(
            account_id="acct_rule_test",
            risk_tier="low",
            home_country="US",
            baseline_amount=50.0,
            tenure_days=365,
        ),
        merchant_weight=merchant_weight,
        hour_utc=hour,
    )


def codes(outcome) -> list[str]:
    return [hit.code for hit in outcome.reasons]


def test_default_snapshot_exposes_every_rule():
    engine = RiskScoringEngine()
    snapshot = engine.snapshot()

    assert snapshot["version"].startswith("pyronaut-risk-")
    assert len(snapshot["rules"]) == 8
    assert snapshot["weights"]["velocity_burst"] == 70
    assert snapshot["thresholds"]["velocity_micro_count_1m"] == 5
    assert snapshot["decisions"] == {
        "challenge_at_or_above": 35,
        "block_at_or_above": 70,
    }
    assert "crypto" in snapshot["high_risk_merchants"]


def test_velocity_micro_burst_triggers_before_macro_limit():
    engine = RiskScoringEngine()
    micro_tx = make_tx(amount=1.5)
    context = make_context()

    quiet = engine.evaluate(
        micro_tx,
        WindowFeatures(tx_count_1m=5, tx_count_5m=5),
        context,
    )
    assert "velocity_burst" not in codes(quiet)

    burst = engine.evaluate(
        micro_tx,
        WindowFeatures(tx_count_1m=6, tx_count_5m=6),
        context,
    )
    assert "velocity_burst" in codes(burst)
    assert "micro-amount" in burst.reasons[0].detail


def test_velocity_macro_burst_uses_higher_threshold():
    engine = RiskScoringEngine()
    normal_amount_tx = make_tx(amount=80.0)
    context = make_context()

    below = engine.evaluate(
        normal_amount_tx,
        WindowFeatures(tx_count_1m=12, tx_count_5m=12),
        context,
    )
    assert "velocity_burst" not in codes(below)

    above = engine.evaluate(
        normal_amount_tx,
        WindowFeatures(tx_count_1m=13, tx_count_5m=13),
        context,
    )
    assert "velocity_burst" in codes(above)


def test_amount_zscore_requires_history_and_three_sigma():
    engine = RiskScoringEngine()
    context = make_context()

    no_history = engine.evaluate(
        make_tx(amount=500.0),
        WindowFeatures(
            prior_tx_count_1h=4,
            amount_mean_1h=100.0,
            amount_stddev_1h=10.0,
        ),
        context,
    )
    assert "amount_zscore" not in codes(no_history)

    within_range = engine.evaluate(
        make_tx(amount=110.0),
        WindowFeatures(
            prior_tx_count_1h=10,
            amount_mean_1h=100.0,
            amount_stddev_1h=10.0,
        ),
        context,
    )
    assert "amount_zscore" not in codes(within_range)

    outlier = engine.evaluate(
        make_tx(amount=140.0),
        WindowFeatures(
            prior_tx_count_1h=10,
            amount_mean_1h=100.0,
            amount_stddev_1h=10.0,
        ),
        context,
    )
    assert "amount_zscore" in codes(outlier)


def test_impossible_travel_requires_distance_and_speed():
    engine = RiskScoringEngine()
    context = make_context()

    local = engine.evaluate(
        make_tx(),
        WindowFeatures(
            distance_from_last_km=10.0,
            implied_speed_kmh=50_000.0,
            seconds_since_last_tx=5.0,
        ),
        context,
    )
    assert "impossible_travel" not in codes(local)

    slow = engine.evaluate(
        make_tx(),
        WindowFeatures(
            distance_from_last_km=500.0,
            implied_speed_kmh=500.0,
            seconds_since_last_tx=3600.0,
        ),
        context,
    )
    assert "impossible_travel" not in codes(slow)

    impossible = engine.evaluate(
        make_tx(),
        WindowFeatures(
            distance_from_last_km=5500.0,
            implied_speed_kmh=5_000_000.0,
            seconds_since_last_tx=2.0,
        ),
        context,
    )
    assert "impossible_travel" in codes(impossible)


def test_ip_fanout_and_account_ip_jump_thresholds():
    engine = RiskScoringEngine()
    context = make_context()

    fanout_below = engine.evaluate(
        make_tx(),
        WindowFeatures(ip_accounts_5m=4, ip_cards_5m=4),
        context,
    )
    assert "ip_fanout" not in codes(fanout_below)

    fanout = engine.evaluate(
        make_tx(), WindowFeatures(ip_accounts_5m=5, ip_cards_5m=5), context
    )
    assert "ip_fanout" in codes(fanout)

    jump_below = engine.evaluate(
        make_tx(), WindowFeatures(account_unique_ips_5m=3), context
    )
    assert "account_ip_jump" not in codes(jump_below)

    jump = engine.evaluate(
        make_tx(), WindowFeatures(account_unique_ips_5m=4), context
    )
    assert "account_ip_jump" in codes(jump)


def test_merchant_country_and_nighttime_rules():
    engine = RiskScoringEngine()

    risky_merchant = engine.evaluate(
        make_tx(merchant="crypto"), WindowFeatures(), make_context(merchant_weight=2.5)
    )
    assert "high_risk_merchant" in codes(risky_merchant)

    safe_merchant = engine.evaluate(
        make_tx(merchant="grocery"), WindowFeatures(), make_context(merchant_weight=1.0)
    )
    assert "high_risk_merchant" not in codes(safe_merchant)

    risky_country = engine.evaluate(
        make_tx(country="IR"), WindowFeatures(), make_context()
    )
    assert "high_risk_country" in codes(risky_country)

    nighttime = engine.evaluate(make_tx(), WindowFeatures(), make_context(hour=2))
    assert "nighttime_activity" in codes(nighttime)

    daytime = engine.evaluate(make_tx(), WindowFeatures(), make_context(hour=14))
    assert "nighttime_activity" not in codes(daytime)


def test_composite_score_decisions_and_cap():
    engine = RiskScoringEngine()

    allow = engine.evaluate(make_tx(), WindowFeatures(), make_context(hour=14))
    assert allow.risk_score == 0
    assert allow.decision == "ALLOW"

    challenge = engine.evaluate(
        make_tx(amount=140.0),
        WindowFeatures(
            prior_tx_count_1h=10,
            amount_mean_1h=100.0,
            amount_stddev_1h=10.0,
        ),
        make_context(hour=14),
    )
    assert challenge.risk_score == 45
    assert challenge.decision == "CHALLENGE"

    block = engine.evaluate(
        make_tx(amount=1.0),
        WindowFeatures(tx_count_1m=13, tx_count_5m=13),
        make_context(hour=14),
    )
    assert block.risk_score == 70
    assert block.decision == "BLOCK"

    capped = engine.evaluate(
        make_tx(amount=1.0, country="IR"),
        WindowFeatures(tx_count_1m=13, tx_count_5m=13),
        make_context(hour=2),
    )
    assert capped.risk_score == 100
    assert capped.decision == "BLOCK"


def test_reload_applies_overrides_and_preserves_other_settings():
    engine = RiskScoringEngine()

    snapshot = engine.reload(
        RuleOverrides(velocity_count_1m=20, velocity_micro_count_1m=10)
    )
    assert snapshot["thresholds"]["velocity_count_1m"] == 20, snapshot["thresholds"]
    assert (
        snapshot["thresholds"]["velocity_micro_count_1m"] == 10
    ), snapshot["thresholds"]

    relaxed = engine.evaluate(
        make_tx(amount=80.0),
        WindowFeatures(tx_count_1m=13, tx_count_5m=13),
        make_context(),
    )
    assert "velocity_burst" not in codes(relaxed), codes(relaxed)

    snapshot = engine.reload(RuleOverrides(block_threshold=80))
    assert snapshot["thresholds"]["velocity_count_1m"] == 20, snapshot["thresholds"]
    assert snapshot["decisions"]["block_at_or_above"] == 80, snapshot["decisions"]

    restored = engine.reload(RuleOverrides(reset_to_defaults=True))
    assert restored["thresholds"]["velocity_count_1m"] == 12, restored["thresholds"]
    assert restored["decisions"]["block_at_or_above"] == 70, restored["decisions"]


@pytest.mark.parametrize(
    "overrides",
    [
        RuleOverrides(velocity_count_1m=0),
        RuleOverrides(velocity_micro_count_1m=0),
        RuleOverrides(velocity_count_1m=10, velocity_micro_count_1m=11),
        RuleOverrides(velocity_count_1m=20, velocity_count_5m=10),
        RuleOverrides(velocity_weight=101),
        RuleOverrides(zscore_threshold=0.0),
        RuleOverrides(zscore_min_history=1),
        RuleOverrides(travel_speed_kmh=0.0),
        RuleOverrides(travel_min_distance_km=(-1.0)),
        RuleOverrides(ip_fanout_accounts_5m=1),
        RuleOverrides(account_ip_jump_ips_5m=1),
        RuleOverrides(challenge_threshold=(-1)),
        RuleOverrides(block_threshold=101),
        RuleOverrides(challenge_threshold=70),
    ],
)
def test_reload_rejects_invalid_configuration(overrides):
    engine = RiskScoringEngine()
    with pytest.raises(ValueError):
        engine.reload(overrides)
