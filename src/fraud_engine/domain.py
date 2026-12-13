"""Typed domain objects shared by the HTTP, windowing, and scoring layers."""

import math
from dataclasses import dataclass, field

from micronaut.serde.annotation import Serdeable


@Serdeable
@dataclass
class Transaction:
    """An incoming payment event.

    ``timestamp`` is epoch seconds. When omitted the server clock is used.
    ``lat``/``lon`` are optional because not every merchant reports a geo point.
    """

    tx_id: str
    account_id: str
    amount: float
    card_hash: str = ""
    currency: str = "USD"
    merchant_category: str = "retail"
    ip: str = ""
    country: str = "US"
    lat: float | None = None
    lon: float | None = None
    timestamp: float | None = None


@Serdeable
@dataclass
class SimulateRequest:
    """Request body for the built-in synthetic traffic generator."""

    count: int = 300
    fraud_ratio: float = 0.15
    seed: int = 42
    reset_windows: bool = True


@Serdeable
@dataclass
class RuleOverrides:
    """Partial, hot-reloadable rule configuration.

    Every field is optional: only the supplied values are applied. Setting
    ``reset_to_defaults`` restores the shipped thresholds before applying the
    remaining values.
    """

    reset_to_defaults: bool = False
    velocity_count_1m: int | None = None
    velocity_micro_count_1m: int | None = None
    velocity_count_5m: int | None = None
    velocity_weight: int | None = None
    zscore_threshold: float | None = None
    zscore_weight: int | None = None
    zscore_min_history: int | None = None
    travel_speed_kmh: float | None = None
    travel_min_distance_km: float | None = None
    travel_weight: int | None = None
    ip_fanout_accounts_5m: int | None = None
    ip_fanout_weight: int | None = None
    account_ip_jump_ips_5m: int | None = None
    account_ip_jump_weight: int | None = None
    challenge_threshold: int | None = None
    block_threshold: int | None = None


@dataclass(frozen=True)
class GeoPoint:
    lat: float
    lon: float


@dataclass
class TxEvent:
    """Internal compact event retained in the rolling windows."""

    tx_id: str
    account_id: str
    card_hash: str
    amount: float
    currency: str
    merchant_category: str
    ip: str
    country: str
    lat: float | None
    lon: float | None
    timestamp: float


def _finite(value: float | None, digits: int = 4) -> float | None:
    """Round a float for JSON, mapping NaN/infinity to ``None``."""

    if value is None:
        return None
    if not math.isfinite(value):
        return None
    return round(value, digits)


@dataclass
class WindowFeatures:
    """Features extracted from Java-owned rolling state for Python scoring."""

    tx_count_1m: int = 0
    tx_count_5m: int = 0
    tx_count_1h: int = 0
    unique_ips_5m: int = 0
    unique_cards_5m: int = 0
    amount_sum_1h: float = 0.0
    amount_mean_1h: float = 0.0
    amount_stddev_1h: float = 0.0
    prior_tx_count_1h: int = 0
    last_geo_point: GeoPoint | None = None
    last_tx_timestamp: float | None = None
    seconds_since_last_tx: float | None = None
    distance_from_last_km: float | None = None
    implied_speed_kmh: float | None = None
    ip_accounts_5m: int = 0
    ip_cards_5m: int = 0
    account_unique_ips_5m: int = 0

    def to_dict(self) -> dict[str, float | int | str | None]:
        """JSON-friendly view returned to API clients."""

        return {
            "tx_count_1m": self.tx_count_1m,
            "tx_count_5m": self.tx_count_5m,
            "tx_count_1h": self.tx_count_1h,
            "unique_ips_5m": self.unique_ips_5m,
            "unique_cards_5m": self.unique_cards_5m,
            "amount_sum_1h": _finite(self.amount_sum_1h),
            "amount_mean_1h": _finite(self.amount_mean_1h),
            "amount_stddev_1h": _finite(self.amount_stddev_1h),
            "ip_accounts_5m": self.ip_accounts_5m,
            "ip_cards_5m": self.ip_cards_5m,
            "account_unique_ips_5m": self.account_unique_ips_5m,
            "seconds_since_last_tx": _finite(self.seconds_since_last_tx, 3),
            "distance_from_last_km": _finite(self.distance_from_last_km, 3),
            "implied_speed_kmh": _finite(self.implied_speed_kmh, 3),
        }


@dataclass
class AccountProfile:
    """Cached risk profile for an account."""

    account_id: str
    risk_tier: str
    home_country: str
    baseline_amount: float
    tenure_days: int


@dataclass
class RuleHit:
    """One triggered rule contribution."""

    code: str
    name: str
    weight: int
    detail: str


@dataclass
class ScoreOutcome:
    """Result produced by the in-process Python scoring engine."""

    tx_id: str
    account_id: str
    risk_score: int
    decision: str
    reasons: list[RuleHit]
    model_version: str
    scored_at: float
    features: WindowFeatures = field(default_factory=WindowFeatures)


@dataclass
class EvictionReport:
    """Result of one scheduled window-eviction pass."""

    accounts_scanned: int = 0
    accounts_evicted: int = 0
    ips_evicted: int = 0
    events_evicted: int = 0
    active_accounts: int = 0
    active_ips: int = 0
    tracked_events: int = 0
