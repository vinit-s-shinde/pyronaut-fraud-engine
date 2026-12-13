"""Expressive, hot-reloadable Python risk rules.

The rules read live window features produced by the Java-backed
``SlidingWindowStore``. They run in-process on GraalPy: no HTTP, gRPC, or
serialization hop separates the state from the scoring logic.
"""

import threading
import time
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime, timezone

from jakarta.inject import Singleton

from .domain import (
    AccountProfile,
    RuleHit,
    RuleOverrides,
    ScoreOutcome,
    Transaction,
    WindowFeatures,
)

MODEL_VERSION = "pyronaut-risk-1.0.0"


@dataclass
class RuleConfig:
    """Tunable thresholds and weights for the composite score."""

    velocity_count_1m: int = 12
    velocity_micro_count_1m: int = 5
    velocity_count_5m: int = 30
    velocity_weight: int = 70

    zscore_threshold: float = 3.0
    zscore_min_history: int = 5
    zscore_weight: int = 45

    travel_speed_kmh: float = 900.0
    travel_min_distance_km: float = 100.0
    travel_weight: int = 65

    ip_fanout_accounts_5m: int = 5
    ip_fanout_cards_5m: int = 5
    ip_fanout_weight: int = 38

    account_ip_jump_ips_5m: int = 4
    account_ip_jump_weight: int = 22

    high_risk_merchant_weight: int = 18
    high_risk_country_weight: int = 28
    nighttime_weight: int = 8

    micro_amount_threshold: float = 5.0
    challenge_threshold: int = 35
    block_threshold: int = 70

    high_risk_merchants: list[str] = field(
        default_factory=lambda: [
            "crypto",
            "gambling",
            "wire_transfer",
            "gift_cards",
            "adult",
        ]
    )
    high_risk_countries: list[str] = field(
        default_factory=lambda: ["KP", "IR", "SY", "CU", "AF"]
    )


@dataclass
class ScoringContext:
    """Ambient information resolved from Caffeine caches before scoring."""

    account_profile: AccountProfile
    merchant_weight: float
    hour_utc: int


class _Rule:
    code = ""
    name = ""
    description = ""

    def evaluate(
        self,
        tx: Transaction,
        features: WindowFeatures,
        context: ScoringContext,
        config: RuleConfig,
    ) -> RuleHit | None:
        raise NotImplementedError


class VelocityBurstRule(_Rule):
    code = "velocity_burst"
    name = "Card-testing velocity burst"
    description = "Too many transactions in 1m/5m windows, typical of card testing."

    def evaluate(self, tx, features, context, config):
        micro = tx.amount <= config.micro_amount_threshold
        limit_1m = (
            config.velocity_micro_count_1m if micro else config.velocity_count_1m
        )
        if (
            features.tx_count_1m <= limit_1m
            and features.tx_count_5m <= config.velocity_count_5m
        ):
            return None
        detail = (
            f"{features.tx_count_1m} tx/60s (limit {limit_1m}), "
            f"{features.tx_count_5m} tx/5m (limit {config.velocity_count_5m})"
        )
        if micro:
            detail += f"; micro-amount {tx.amount:.2f} consistent with card testing"
        return RuleHit(self.code, self.name, config.velocity_weight, detail)


class AmountAnomalyRule(_Rule):
    code = "amount_zscore"
    name = "Amount anomaly (z-score)"
    description = "Transaction amount deviates sharply from the account's 1h baseline."

    def evaluate(self, tx, features, context, config):
        if features.prior_tx_count_1h < config.zscore_min_history:
            return None
        mean = features.amount_mean_1h
        if mean <= 0.0 or tx.amount <= mean:
            return None
        # A floor keeps low-variance accounts from producing division by zero.
        effective_stddev = max(
            features.amount_stddev_1h, mean * 0.05, 0.5
        )
        zscore = (tx.amount - mean) / effective_stddev
        if zscore < config.zscore_threshold:
            return None
        detail = (
            f"amount {tx.amount:.2f} is {zscore:.2f} sigma from mean "
            f"{mean:.2f} (threshold {config.zscore_threshold:.2f})"
        )
        return RuleHit(self.code, self.name, config.zscore_weight, detail)


class ImpossibleTravelRule(_Rule):
    code = "impossible_travel"
    name = "Impossible travel"
    description = "Consecutive geo points imply faster-than-air travel."

    def evaluate(self, tx, features, context, config):
        if (
            features.distance_from_last_km is None
            or features.implied_speed_kmh is None
        ):
            return None
        if features.distance_from_last_km < config.travel_min_distance_km:
            return None
        if features.implied_speed_kmh <= config.travel_speed_kmh:
            return None
        elapsed = features.seconds_since_last_tx or 0.0
        detail = (
            f"{features.distance_from_last_km:.1f} km in {elapsed:.2f}s implies "
            f"{features.implied_speed_kmh:.0f} km/h "
            f"(limit {config.travel_speed_kmh:.0f} km/h)"
        )
        return RuleHit(self.code, self.name, config.travel_weight, detail)


class IpFanOutRule(_Rule):
    code = "ip_fanout"
    name = "IP fan-out"
    description = "One IP is firing transactions for many accounts or cards."

    def evaluate(self, tx, features, context, config):
        if (
            features.ip_accounts_5m < config.ip_fanout_accounts_5m
            and features.ip_cards_5m < config.ip_fanout_cards_5m
        ):
            return None
        detail = (
            f"{features.ip_accounts_5m} accounts / {features.ip_cards_5m} cards "
            f"from {tx.ip or 'unknown IP'} in 5m "
            f"(limits {config.ip_fanout_accounts_5m}/{config.ip_fanout_cards_5m})"
        )
        return RuleHit(self.code, self.name, config.ip_fanout_weight, detail)


class AccountIpJumpRule(_Rule):
    code = "account_ip_jump"
    name = "Account IP hopping"
    description = "One account is suddenly presenting many distinct IPs."

    def evaluate(self, tx, features, context, config):
        if features.account_unique_ips_5m < config.account_ip_jump_ips_5m:
            return None
        detail = (
            f"{features.account_unique_ips_5m} distinct IPs for the account in 5m "
            f"(limit {config.account_ip_jump_ips_5m})"
        )
        return RuleHit(self.code, self.name, config.account_ip_jump_weight, detail)


class HighRiskMerchantRule(_Rule):
    code = "high_risk_merchant"
    name = "High-risk merchant category"
    description = "Merchant category carries elevated fraud exposure."

    def evaluate(self, tx, features, context, config):
        category = (tx.merchant_category or "retail").strip().lower()
        if category not in config.high_risk_merchants and context.merchant_weight < 2.0:
            return None
        detail = (
            f"category '{category}' has cached risk weight "
            f"{context.merchant_weight:.2f}"
        )
        return RuleHit(self.code, self.name, config.high_risk_merchant_weight, detail)


class HighRiskCountryRule(_Rule):
    code = "high_risk_country"
    name = "High-risk country"
    description = "Transaction originates from a high-risk jurisdiction."

    def evaluate(self, tx, features, context, config):
        country = (tx.country or "").strip().upper()
        if country not in config.high_risk_countries:
            return None
        return RuleHit(
            self.code,
            self.name,
            config.high_risk_country_weight,
            f"country '{country}' is on the high-risk list",
        )


class NighttimeActivityRule(_Rule):
    code = "nighttime_activity"
    name = "Nighttime activity"
    description = "Transaction occurs during the 00:00-05:59 UTC risk window."

    def evaluate(self, tx, features, context, config):
        if context.hour_utc >= 6:
            return None
        return RuleHit(
            self.code,
            self.name,
            config.nighttime_weight,
            f"UTC hour {context.hour_utc:02d}:00 is outside normal activity",
        )


_RULES: tuple[_Rule, ...] = (
    VelocityBurstRule(),
    AmountAnomalyRule(),
    ImpossibleTravelRule(),
    IpFanOutRule(),
    AccountIpJumpRule(),
    HighRiskMerchantRule(),
    HighRiskCountryRule(),
    NighttimeActivityRule(),
)


@Singleton
class RiskScoringEngine:
    """Composite Python scorer with atomic hot-reload of thresholds/weights."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._config = RuleConfig()
        self._updated_at = time.time()

    def evaluate(
        self,
        tx: Transaction,
        features: WindowFeatures,
        context: ScoringContext,
    ) -> ScoreOutcome:
        with self._lock:
            config = replace(
                self._config,
                high_risk_merchants=list(self._config.high_risk_merchants),
                high_risk_countries=list(self._config.high_risk_countries),
            )

        hits: list[RuleHit] = []
        for rule in _RULES:
            hit = rule.evaluate(tx, features, context, config)
            if hit is not None:
                hits.append(hit)

        score = min(100, sum(hit.weight for hit in hits))
        if score >= config.block_threshold:
            decision = "BLOCK"
        elif score >= config.challenge_threshold:
            decision = "CHALLENGE"
        else:
            decision = "ALLOW"

        return ScoreOutcome(
            tx_id=tx.tx_id,
            account_id=tx.account_id,
            risk_score=score,
            decision=decision,
            reasons=hits,
            model_version=MODEL_VERSION,
            scored_at=time.time(),
            features=features,
        )

    # ------------------------------------------------------------- rule admin

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            config = self._config
            updated_at = self._updated_at

        config_dict = asdict(config)
        thresholds = {
            key: value
            for key, value in config_dict.items()
            if key
            not in (
                "velocity_weight",
                "zscore_weight",
                "travel_weight",
                "ip_fanout_weight",
                "account_ip_jump_weight",
                "high_risk_merchant_weight",
                "high_risk_country_weight",
                "nighttime_weight",
                "challenge_threshold",
                "block_threshold",
                "high_risk_merchants",
                "high_risk_countries",
            )
        }
        weights = {
            "velocity_burst": config.velocity_weight,
            "amount_zscore": config.zscore_weight,
            "impossible_travel": config.travel_weight,
            "ip_fanout": config.ip_fanout_weight,
            "account_ip_jump": config.account_ip_jump_weight,
            "high_risk_merchant": config.high_risk_merchant_weight,
            "high_risk_country": config.high_risk_country_weight,
            "nighttime_activity": config.nighttime_weight,
        }
        return {
            "version": MODEL_VERSION,
            "updated_at": datetime.fromtimestamp(
                updated_at, timezone.utc
            ).isoformat(),
            "decisions": {
                "challenge_at_or_above": config.challenge_threshold,
                "block_at_or_above": config.block_threshold,
            },
            "thresholds": thresholds,
            "weights": weights,
            "high_risk_merchants": list(config.high_risk_merchants),
            "high_risk_countries": list(config.high_risk_countries),
            "rules": [
                {
                    "code": rule.code,
                    "name": rule.name,
                    "description": rule.description,
                    "weight": weights[rule.code],
                }
                for rule in _RULES
            ],
        }

    def reload(self, overrides: RuleOverrides) -> dict[str, object]:
        """Apply partial overrides, validate them, and swap configuration atomically."""

        with self._lock:
            config = (
                RuleConfig()
                if overrides.reset_to_defaults
                else replace(
                    self._config,
                    high_risk_merchants=list(self._config.high_risk_merchants),
                    high_risk_countries=list(self._config.high_risk_countries),
                )
            )
            for override_field in fields(RuleOverrides):
                name = override_field.name
                if name == "reset_to_defaults":
                    continue
                value = getattr(overrides, name)
                if value is None:
                    continue
                if not hasattr(config, name):
                    continue
                setattr(config, name, value)
            self._validate(config)
            self._config = config
            self._updated_at = time.time()
        return self.snapshot()

    @staticmethod
    def _validate(config: RuleConfig) -> None:
        if config.velocity_count_1m < 1:
            raise ValueError("velocity_count_1m must be >= 1")
        if config.velocity_micro_count_1m < 1:
            raise ValueError("velocity_micro_count_1m must be >= 1")
        if config.velocity_micro_count_1m > config.velocity_count_1m:
            raise ValueError(
                "velocity_micro_count_1m must not exceed velocity_count_1m"
            )
        if config.velocity_count_5m < config.velocity_count_1m:
            raise ValueError(
                "velocity_count_5m must be greater than or equal to velocity_count_1m"
            )
        for name in (
            "velocity_weight",
            "zscore_weight",
            "travel_weight",
            "ip_fanout_weight",
            "account_ip_jump_weight",
            "high_risk_merchant_weight",
            "high_risk_country_weight",
            "nighttime_weight",
        ):
            value = getattr(config, name)
            if value < 0 or value > 100:
                raise ValueError(f"{name} must be between 0 and 100")
        if config.zscore_threshold <= 0.0:
            raise ValueError("zscore_threshold must be greater than 0")
        if config.zscore_min_history < 2:
            raise ValueError("zscore_min_history must be at least 2")
        if config.travel_speed_kmh <= 0.0:
            raise ValueError("travel_speed_kmh must be greater than 0")
        if config.travel_min_distance_km < 0.0:
            raise ValueError("travel_min_distance_km must not be negative")
        if config.ip_fanout_accounts_5m < 2 or config.ip_fanout_cards_5m < 2:
            raise ValueError("IP fan-out thresholds must be at least 2")
        if config.account_ip_jump_ips_5m < 2:
            raise ValueError("account_ip_jump_ips_5m must be at least 2")
        if config.challenge_threshold < 0:
            raise ValueError("challenge_threshold must not be negative")
        if config.block_threshold > 100:
            raise ValueError("block_threshold must not exceed 100")
        if config.challenge_threshold >= config.block_threshold:
            raise ValueError(
                "challenge_threshold must be lower than block_threshold"
            )
