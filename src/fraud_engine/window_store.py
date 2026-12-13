"""Thread-safe rolling-window state owned by the Micronaut layer.

All counters, deques, and last-seen geo points live in this singleton so every
request thread and every pooled GraalPy context observes the same state.
"""

import math
import threading
import time
from collections import deque

from jakarta.inject import Singleton

from .domain import EvictionReport, GeoPoint, Transaction, TxEvent, WindowFeatures
from .geo import haversine_km, implied_speed_kmh

WINDOW_1M = 60.0
WINDOW_5M = 300.0
WINDOW_1H = 3600.0
MAX_EVENTS_PER_ACCOUNT = 5000
MAX_EVENTS_PER_IP = 10000


class _AccountWindow:
    __slots__ = ("events", "last_timestamp")

    def __init__(self) -> None:
        self.events: deque[TxEvent] = deque()
        self.last_timestamp = 0.0


class _IpWindow:
    __slots__ = ("events", "last_timestamp")

    def __init__(self) -> None:
        self.events: deque[tuple[float, str, str]] = deque()
        self.last_timestamp = 0.0


@Singleton
class SlidingWindowStore:
    """Per-account and per-IP rolling windows with atomic feature extraction.

    Events are kept ordered per key. A lock makes append + feature computation
    atomic, which is what allows request threads to score against a consistent
    snapshot without any external store.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._accounts: dict[str, _AccountWindow] = {}
        self._ips: dict[str, _IpWindow] = {}
        self._total_events_recorded = 0

    # ------------------------------------------------------------------ write

    def record_and_extract(self, tx: Transaction) -> WindowFeatures:
        """Append ``tx`` and return features computed against the prior window."""

        incoming_ts = time.time() if tx.timestamp is None else float(tx.timestamp)
        with self._lock:
            state = self._accounts.get(tx.account_id)
            if state is None:
                state = _AccountWindow()
                self._accounts[tx.account_id] = state

            # Keep per-account time monotonic so a skewed event cannot evict the
            # live window or make counts go backwards.
            event_ts = max(incoming_ts, state.last_timestamp)
            self._prune_account_locked(state, event_ts - WINDOW_1H)

            features = self._extract_locked(tx, state, event_ts)
            event = TxEvent(
                tx_id=tx.tx_id,
                account_id=tx.account_id,
                card_hash=tx.card_hash,
                amount=tx.amount,
                currency=tx.currency,
                merchant_category=tx.merchant_category,
                ip=tx.ip,
                country=tx.country,
                lat=tx.lat,
                lon=tx.lon,
                timestamp=event_ts,
            )
            state.events.append(event)
            state.last_timestamp = event_ts
            if len(state.events) > MAX_EVENTS_PER_ACCOUNT:
                state.events.popleft()

            self._record_ip_locked(event)
            self._total_events_recorded += 1
            return features

    def _record_ip_locked(self, event: TxEvent) -> None:
        if not event.ip:
            return
        state = self._ips.get(event.ip)
        if state is None:
            state = _IpWindow()
            self._ips[event.ip] = state
        state.last_timestamp = max(state.last_timestamp, event.timestamp)
        state.events.append((event.timestamp, event.account_id, event.card_hash))
        while state.events and state.events[0][0] < state.last_timestamp - WINDOW_1H:
            state.events.popleft()
        if len(state.events) > MAX_EVENTS_PER_IP:
            state.events.popleft()

    # --------------------------------------------------------------- features

    def _extract_locked(
        self, tx: Transaction, state: _AccountWindow, event_ts: float
    ) -> WindowFeatures:
        features = WindowFeatures()
        cutoff_1m = event_ts - WINDOW_1M
        cutoff_5m = event_ts - WINDOW_5M
        cutoff_1h = event_ts - WINDOW_1H

        prior_count = 0
        amount_sum = 0.0
        amount_sq_sum = 0.0
        ips_5m: set[str] = set()
        cards_5m: set[str] = set()
        last_geo: GeoPoint | None = None
        last_ts: float | None = None

        for event in state.events:
            if event.timestamp < cutoff_1h:
                continue
            prior_count += 1
            amount_sum += event.amount
            amount_sq_sum += event.amount * event.amount
            if event.timestamp >= cutoff_5m:
                if event.ip:
                    ips_5m.add(event.ip)
                if event.card_hash:
                    cards_5m.add(event.card_hash)
            if event.lat is not None and event.lon is not None:
                last_geo = GeoPoint(event.lat, event.lon)
            last_ts = event.timestamp

        # Current transaction contributes to velocity and uniqueness.
        features.tx_count_1m = self._count_since(state.events, cutoff_1m) + 1
        features.tx_count_5m = self._count_since(state.events, cutoff_5m) + 1
        features.prior_tx_count_1h = prior_count
        features.tx_count_1h = prior_count + 1
        if tx.ip:
            ips_5m.add(tx.ip)
        if tx.card_hash:
            cards_5m.add(tx.card_hash)
        features.unique_ips_5m = len(ips_5m)
        features.unique_cards_5m = len(cards_5m)
        features.amount_sum_1h = amount_sum + tx.amount
        features.last_geo_point = last_geo
        features.last_tx_timestamp = last_ts

        if prior_count:
            features.amount_mean_1h = amount_sum / prior_count
            if prior_count >= 2:
                variance = max(
                    0.0,
                    (amount_sq_sum / prior_count)
                    - (features.amount_mean_1h * features.amount_mean_1h),
                )
                features.amount_stddev_1h = math.sqrt(variance)

        if last_ts is not None:
            features.seconds_since_last_tx = max(0.0, event_ts - last_ts)
            if (
                last_geo is not None
                and tx.lat is not None
                and tx.lon is not None
            ):
                current_geo = GeoPoint(tx.lat, tx.lon)
                distance = haversine_km(last_geo, current_geo)
                features.distance_from_last_km = distance
                features.implied_speed_kmh = implied_speed_kmh(
                    distance, features.seconds_since_last_tx
                )

        features.account_unique_ips_5m = len(ips_5m)

        if tx.ip:
            ip_state = self._ips.get(tx.ip)
            if ip_state is not None:
                accounts_5m: set[str] = set()
                cards_on_ip_5m: set[str] = set()
                for ts, account_id, card_hash in ip_state.events:
                    if ts < cutoff_5m:
                        continue
                    accounts_5m.add(account_id)
                    if card_hash:
                        cards_on_ip_5m.add(card_hash)
                accounts_5m.add(tx.account_id)
                if tx.card_hash:
                    cards_on_ip_5m.add(tx.card_hash)
                features.ip_accounts_5m = len(accounts_5m)
                features.ip_cards_5m = len(cards_on_ip_5m)

        return features

    @staticmethod
    def _count_since(events: deque[TxEvent], cutoff: float) -> int:
        count = 0
        for event in reversed(events):
            if event.timestamp < cutoff:
                break
            count += 1
        return count

    # -------------------------------------------------------------- lifecycle

    @staticmethod
    def _prune_account_locked(state: _AccountWindow, cutoff: float) -> None:
        while state.events and state.events[0].timestamp < cutoff:
            state.events.popleft()

    def evict_expired(self, now: float | None = None) -> EvictionReport:
        """Drop events older than one hour and delete empty keys."""

        current = time.time() if now is None else now
        cutoff = current - WINDOW_1H
        report = EvictionReport()
        with self._lock:
            for account_id in list(self._accounts):
                state = self._accounts[account_id]
                before = len(state.events)
                self._prune_account_locked(state, cutoff)
                removed = before - len(state.events)
                report.accounts_scanned += 1
                report.events_evicted += removed
                if not state.events:
                    del self._accounts[account_id]
                    report.accounts_evicted += 1

            for ip in list(self._ips):
                state = self._ips[ip]
                while state.events and state.events[0][0] < cutoff:
                    state.events.popleft()
                if not state.events:
                    del self._ips[ip]
                    report.ips_evicted += 1

            report.active_accounts = len(self._accounts)
            report.active_ips = len(self._ips)
            report.tracked_events = sum(
                len(state.events) for state in self._accounts.values()
            )
        return report

    def reset(self) -> None:
        """Clear every window (used by deterministic simulations and tests)."""

        with self._lock:
            self._accounts.clear()
            self._ips.clear()
            self._total_events_recorded = 0

    # ------------------------------------------------------------------- reads

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "active_accounts": len(self._accounts),
                "active_ips": len(self._ips),
                "tracked_events": sum(
                    len(state.events) for state in self._accounts.values()
                ),
                "total_events_recorded": self._total_events_recorded,
            }

    def account_event_count(self, account_id: str) -> int:
        with self._lock:
            state = self._accounts.get(account_id)
            return 0 if state is None else len(state.events)
