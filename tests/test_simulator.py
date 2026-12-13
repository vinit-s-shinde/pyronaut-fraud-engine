"""Tests for the deterministic synthetic fraud stream."""

from collections import Counter

from fraud_engine.simulator import (
    FRAUD_TYPES,
    WARMUP_TRANSACTIONS,
    generate_stream,
)


def test_stream_is_deterministic_for_a_seed():
    first = generate_stream(count=120, fraud_ratio=0.15, seed=123)
    second = generate_stream(count=120, fraud_ratio=0.15, seed=123)
    other = generate_stream(count=120, fraud_ratio=0.15, seed=124)

    assert [item.transaction.tx_id for item in first] == [
        item.transaction.tx_id for item in second
    ]
    assert [item.transaction.tx_id for item in first] != [
        item.transaction.tx_id for item in other
    ]


def test_stream_mixes_normal_traffic_and_all_fraud_types():
    stream = generate_stream(count=150, fraud_ratio=0.3, seed=9)
    counted = [item for item in stream if item.counted]
    fraud = [item for item in counted if item.is_fraud]

    assert len(counted) > 0
    assert len(fraud) > 0
    assert len([item for item in counted if not item.is_fraud]) > 0
    assert set(item.fraud_type for item in fraud) == set(FRAUD_TYPES)
    assert all(item.fraud_type == "normal" for item in counted if not item.is_fraud)


def test_warmup_history_is_excluded_from_labels():
    stream = generate_stream(count=100, fraud_ratio=0.15, seed=5)
    warmup = [item for item in stream if not item.counted]

    assert len(warmup) > 0
    assert len(warmup) % WARMUP_TRANSACTIONS == 0
    assert all(item.fraud_type == "normal" for item in warmup)
    assert all(not item.is_fraud for item in warmup)


def test_amounts_geo_and_ids_are_well_formed():
    stream = generate_stream(count=200, fraud_ratio=0.15, seed=21)
    ids = [item.transaction.tx_id for item in stream]

    assert len(ids) == len(set(ids))
    for item in stream:
        tx = item.transaction
        assert tx.amount > 0.0
        assert tx.account_id.startswith("sim_acct_")
        assert tx.card_hash.startswith("sim_card_")
        assert tx.currency == "USD"
        assert tx.lat is not None and -90.0 <= tx.lat <= 90.0
        assert tx.lon is not None and -180.0 <= tx.lon <= 180.0
        assert tx.timestamp is not None and tx.timestamp > 0.0


def test_velocity_bursts_are_rapid_and_grouped():
    stream = generate_stream(count=150, fraud_ratio=0.3, seed=11)
    velocity = [
        item
        for item in stream
        if item.counted and item.fraud_type == "velocity_burst"
    ]

    assert velocity
    groups = Counter(item.burst_id for item in velocity)
    assert all(16 <= size <= 23 for size in groups.values())
    assert all(item.burst_id for item in velocity)

    by_account: dict[str, list[float]] = {}
    for item in velocity:
        by_account.setdefault(item.transaction.account_id, []).append(
            item.transaction.timestamp
        )
    for timestamps in by_account.values():
        gaps = [
            later - earlier
            for earlier, later in zip(timestamps, timestamps[1:])
        ]
        # Burst events can interleave with other personas, but each account's
        # own transaction clock must remain strictly increasing.
        assert all(gap > 0.0 for gap in gaps)


def test_zero_fraud_ratio_produces_only_normal_counts():
    stream = generate_stream(count=120, fraud_ratio=0.0, seed=3)
    counted = [item for item in stream if item.counted]

    assert counted
    assert all(not item.is_fraud for item in counted)


def test_timestamps_are_monotonic_per_account():
    stream = generate_stream(count=250, fraud_ratio=0.2, seed=31)
    by_account: dict[str, list[float]] = {}
    for item in stream:
        by_account.setdefault(item.transaction.account_id, []).append(
            item.transaction.timestamp
        )

    for timestamps in by_account.values():
        assert timestamps == sorted(timestamps)
