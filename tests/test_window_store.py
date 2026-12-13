"""Unit tests for the concurrent sliding-window feature store."""

import time

from fraud_engine.domain import GeoPoint, Transaction
from fraud_engine.geo import haversine_km, implied_speed_kmh
from fraud_engine.window_store import SlidingWindowStore


def make_tx(
    tx_id: str,
    account_id: str = "acct_1",
    amount: float = 10.0,
    ip: str = "198.51.100.1",
    card: str = "card_1",
    lat: float | None = None,
    lon: float | None = None,
    timestamp: float = 1000.0,
) -> Transaction:
    return Transaction(
        tx_id=tx_id,
        account_id=account_id,
        amount=amount,
        card_hash=card,
        ip=ip,
        lat=lat,
        lon=lon,
        timestamp=timestamp,
    )


def test_velocity_counts_and_uniqueness():
    store = SlidingWindowStore()
    store.record_and_extract(make_tx("t1", ip="1.1.1.1", card="c1", timestamp=1000))
    store.record_and_extract(make_tx("t2", ip="2.2.2.2", card="c2", timestamp=1010))
    features = store.record_and_extract(
        make_tx("t3", ip="1.1.1.1", card="c2", timestamp=1020)
    )

    assert features.tx_count_1m == 3
    assert features.tx_count_5m == 3
    assert features.tx_count_1h == 3
    assert features.prior_tx_count_1h == 2
    assert features.unique_ips_5m == 2
    assert features.unique_cards_5m == 2
    assert features.seconds_since_last_tx == 10.0


def test_window_boundaries_are_respected():
    store = SlidingWindowStore()
    store.record_and_extract(make_tx("t1", timestamp=800))
    store.record_and_extract(make_tx("t2", timestamp=1100))
    features = store.record_and_extract(make_tx("t3", timestamp=1201))

    # t1 is 401s old (outside 1m/5m), t2 is 101s old (outside 1m, inside 5m).
    assert features.tx_count_1m == 1
    assert features.tx_count_5m == 2
    assert features.tx_count_1h == 3


def test_amount_statistics_use_prior_history():
    store = SlidingWindowStore()
    for index, amount in enumerate((10.0, 20.0, 30.0)):
        features = store.record_and_extract(
            make_tx(f"t{index}", amount=amount, timestamp=1000 + index)
        )

    assert features.prior_tx_count_1h == 2
    assert features.amount_mean_1h == 15.0
    assert features.amount_stddev_1h == 5.0
    assert features.amount_sum_1h == 60.0


def test_haversine_and_implied_speed():
    new_york = GeoPoint(40.7128, -74.0060)
    london = GeoPoint(51.5074, -0.1278)
    distance = haversine_km(new_york, london)
    assert 5500 < distance < 5650
    assert implied_speed_kmh(distance, 60) > 300_000


def test_impossible_travel_features():
    store = SlidingWindowStore()
    store.record_and_extract(
        make_tx("t1", lat=40.7128, lon=-74.0060, timestamp=1000)
    )
    features = store.record_and_extract(
        make_tx("t2", lat=51.5074, lon=-0.1278, timestamp=1002)
    )

    assert features.distance_from_last_km is not None
    assert features.distance_from_last_km > 5000
    assert features.implied_speed_kmh is not None
    assert features.implied_speed_kmh > 1_000_000
    assert features.last_geo_point == GeoPoint(40.7128, -74.0060)


def test_ip_fanout_counts_distinct_accounts_and_cards():
    store = SlidingWindowStore()
    features = None
    for index in range(6):
        features = store.record_and_extract(
            make_tx(
                f"t{index}",
                account_id=f"acct_{index}",
                card=f"card_{index}",
                ip="203.0.113.9",
                timestamp=2000 + index,
            )
        )

    assert features is not None
    assert features.ip_accounts_5m == 6
    assert features.ip_cards_5m == 6


def test_eviction_removes_stale_accounts_and_ips():
    store = SlidingWindowStore()
    store.record_and_extract(make_tx("t1", timestamp=1000))
    store.record_and_extract(
        make_tx("t2", account_id="acct_2", ip="198.51.100.2", timestamp=1000)
    )

    report = store.evict_expired(now=1000 + 3601)

    assert report.events_evicted == 2
    assert report.accounts_evicted == 2
    assert report.ips_evicted == 2
    assert report.active_accounts == 0
    assert store.snapshot()["tracked_events"] == 0


def test_reset_clears_all_state():
    store = SlidingWindowStore()
    store.record_and_extract(make_tx("t1", timestamp=time.time()))
    assert store.snapshot()["active_accounts"] == 1
    store.reset()
    assert store.snapshot()["active_accounts"] == 0
    assert store.snapshot()["active_ips"] == 0
