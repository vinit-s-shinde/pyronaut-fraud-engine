"""Verifies that the Micronaut layer wires the sliding-window and cache beans."""

import pytest

from fraud_engine.cache import RiskProfileCache
from fraud_engine.domain import Transaction
from fraud_engine.maintenance import WindowMaintenance
from fraud_engine.window_store import SlidingWindowStore
from pyronaut.test import MicronautTest, micronaut_test_fixture


@pytest.fixture
def app_context(request):
    fixture = micronaut_test_fixture(
        request, MicronautTest(environments=["test"], transactional=False)
    )
    yield fixture
    fixture.stop()


def test_singleton_beans_are_available(app_context):
    store = app_context[SlidingWindowStore]
    cache = app_context[RiskProfileCache]
    maintenance = app_context[WindowMaintenance]

    store.reset()
    features = store.record_and_extract(
        Transaction(
            tx_id="wiring-1",
            account_id="acct_wiring",
            amount=42.5,
            card_hash="card_wiring",
            ip="192.0.2.10",
            timestamp=1000.0,
        )
    )
    assert features.tx_count_1m == 1
    assert cache.block_reason("acct_blocked_001") is not None
    assert cache.get_account_profile("acct_wiring").account_id == "acct_wiring"

    maintenance.evict_expired_windows()
    assert maintenance.snapshot()["runs"] >= 1
    store.reset()
