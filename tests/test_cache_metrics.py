"""Unit tests for the cache backends and in-memory metrics."""

from fraud_engine import cache as cache_module
from fraud_engine.cache import RiskProfileCache, _TtlCache
from fraud_engine.metrics import MetricsCollector


def test_account_profiles_are_cached():
    cache = RiskProfileCache()
    first = cache.get_account_profile("acct_profile_test")
    second = cache.get_account_profile("acct_profile_test")

    assert first.account_id == second.account_id
    assert first.risk_tier in ("low", "medium", "high")
    assert first.baseline_amount > 0
    snapshot = cache.snapshot()
    assert snapshot["backend"] == "caffeine"
    assert snapshot["account_profiles"]["hits"] >= 1
    assert snapshot["account_profiles"]["estimated_size"] >= 1


def test_blocklist_seed_add_remove():
    cache = RiskProfileCache()
    assert cache.block_reason("acct_blocked_001") is not None
    assert cache.block_reason("acct_blocked_001", ip="203.0.113.66") is not None
    assert cache.block_reason("acct_clean_777") is None

    cache.add_blocklist_entry("card", "card_test_block", "manual review")
    assert cache.block_reason("acct_any", card_hash="card_test_block") == "manual review"
    cache.remove_blocklist_entry("card", "card_test_block")
    assert cache.block_reason("acct_any", card_hash="card_test_block") is None


def test_merchant_weights_are_cached():
    cache = RiskProfileCache()
    assert cache.merchant_weight("crypto") == 2.5
    assert cache.merchant_weight("grocery") == 1.0
    assert cache.merchant_weight("unknown_category") == 1.0
    assert cache.snapshot()["merchant_weights"]["estimated_size"] >= 1


def test_python_ttl_cache_matches_the_caffeine_contract():
    now = [1_000.0]
    cache = _TtlCache(2, 60, clock=lambda: now[0])

    assert cache.getIfPresent("missing") is None
    cache.put("a", 1)
    assert cache.getIfPresent("a") == 1

    now[0] += 61
    assert cache.getIfPresent("a") is None

    cache.put("b", 2)
    cache.put("c", 3)
    cache.put("d", 4)
    assert cache.estimatedSize() == 2
    assert cache.getIfPresent("b") is None
    cache.invalidate("c")
    assert cache.estimatedSize() == 1

    stats = cache.stats()
    assert stats.requestCount() == 4
    assert stats.hitCount() == 1
    assert stats.missCount() == 3
    assert stats.evictionCount() == 2
    assert 0.0 <= stats.hitRate() <= 1.0


def _raise_host_interop_error():
    raise AttributeError("foreign object has no attribute 'newBuilder'")


def test_cache_falls_back_to_python_ttl_without_host_interop(monkeypatch):
    monkeypatch.setattr(
        cache_module, "_caffeine_cache_factory", _raise_host_interop_error
    )

    cache = RiskProfileCache()

    assert cache.backend == "python-ttl"
    assert "AttributeError" in (cache.backend_error or "")
    assert cache.block_reason("acct_blocked_001") is not None
    assert cache.merchant_weight("crypto") == 2.5
    assert cache.get_account_profile("acct_fallback").account_id == "acct_fallback"

    snapshot = cache.snapshot()
    assert snapshot["backend"] == "python-ttl"
    assert snapshot["account_profiles"]["estimated_size"] == 1
    assert snapshot["blocklist"]["estimated_size"] == 3
    assert snapshot["merchant_weights"]["estimated_size"] >= 1


def test_metrics_record_and_percentiles():
    metrics = MetricsCollector()
    for index in range(100):
        metrics.record_score(
            "ALLOW" if index % 2 == 0 else "BLOCK",
            latency_us=100 + index,
            window_us=20 + index,
            score_us=10 + index,
            rule_codes=["velocity_burst"] if index % 2 else [],
        )
    metrics.record_alert()
    metrics.websocket_opened()
    metrics.websocket_opened()
    metrics.websocket_closed()

    snapshot = metrics.snapshot()
    assert snapshot["total_scored"] == 100
    assert snapshot["decisions"] == {"allow": 50, "challenge": 0, "block": 50}
    assert snapshot["alerts_sent"] == 1
    assert snapshot["websocket_connections"] == 1
    assert snapshot["websocket_peak"] == 2
    assert snapshot["rule_hits"]["velocity_burst"] == 50
    latency = snapshot["latency_us"]
    assert latency["p50"] < latency["p95"] < latency["p99"] <= latency["max"]
    assert snapshot["uptime_seconds"] > 0


def test_metrics_reset():
    metrics = MetricsCollector()
    metrics.record_score("CHALLENGE", 500, 100, 50, ["amount_zscore"])
    assert metrics.snapshot()["total_scored"] == 1
    metrics.reset()
    snapshot = metrics.snapshot()
    assert snapshot["total_scored"] == 0
    assert snapshot["decisions"] == {"allow": 0, "challenge": 0, "block": 0}
