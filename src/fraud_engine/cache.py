"""Caffeine-backed caches for account profiles, blocklists, and merchant risk."""

import threading
import zlib

import java
from jakarta.inject import Singleton

from .domain import AccountProfile

Duration = java.type("java.time.Duration")
Caffeine = java.type("com.github.benmanes.caffeine.cache.Caffeine")

BLOCKLIST_SEEDS: dict[str, str] = {
    "account:acct_blocked_001": "account on the sanctions blocklist",
    "card:card_blocked_001": "card reported stolen",
    "ip:203.0.113.66": "IP associated with a confirmed fraud ring",
}

MERCHANT_WEIGHTS: dict[str, float] = {
    "grocery": 1.0,
    "retail": 1.0,
    "restaurant": 1.0,
    "travel": 1.2,
    "electronics": 1.4,
    "pharmacy": 1.1,
    "crypto": 2.5,
    "gambling": 2.4,
    "wire_transfer": 2.2,
    "gift_cards": 2.3,
    "adult": 2.0,
}


@Singleton
class RiskProfileCache:
    """TTL caches shared by every request thread.

    Micronaut's Caffeine module provides the Caffeine classes on the classpath.
    Values stay in-process: no Redis or database round trip is required.
    """

    def __init__(self) -> None:
        self._profiles = (
            Caffeine.newBuilder()
            .maximumSize(10_000)
            .expireAfterWrite(Duration.ofMinutes(15))
            .recordStats()
            .build()
        )
        self._blocklist = (
            Caffeine.newBuilder()
            .maximumSize(50_000)
            .expireAfterWrite(Duration.ofMinutes(5))
            .recordStats()
            .build()
        )
        self._merchant_weights = (
            Caffeine.newBuilder()
            .maximumSize(1_000)
            .expireAfterWrite(Duration.ofHours(1))
            .recordStats()
            .build()
        )
        self._profile_lock = threading.Lock()
        for key, reason in BLOCKLIST_SEEDS.items():
            self._blocklist.put(key, reason)
        for category, weight in MERCHANT_WEIGHTS.items():
            self._merchant_weights.put(category, weight)

    # --------------------------------------------------------------- profiles

    def get_account_profile(self, account_id: str) -> AccountProfile:
        cached = self._profiles.getIfPresent(account_id)
        if cached is not None:
            return cached
        with self._profile_lock:
            cached = self._profiles.getIfPresent(account_id)
            if cached is not None:
                return cached
            profile = self._build_profile(account_id)
            self._profiles.put(account_id, profile)
            return profile

    @staticmethod
    def _build_profile(account_id: str) -> AccountProfile:
        digest = zlib.crc32(account_id.encode("utf-8"))
        tier_pick = digest % 100
        if tier_pick < 70:
            tier = "low"
        elif tier_pick < 93:
            tier = "medium"
        else:
            tier = "high"
        countries = ("US", "GB", "DE", "IN", "BR", "SG", "CA")
        baseline = 20.0 + float(digest % 180)
        return AccountProfile(
            account_id=account_id,
            risk_tier=tier,
            home_country=countries[digest % len(countries)],
            baseline_amount=baseline,
            tenure_days=30 + digest % 3000,
        )

    def invalidate_account(self, account_id: str) -> None:
        self._profiles.invalidate(account_id)

    # -------------------------------------------------------------- blocklist

    def block_reason(
        self, account_id: str, card_hash: str = "", ip: str = ""
    ) -> str | None:
        for key in (
            f"account:{account_id}",
            f"card:{card_hash}" if card_hash else "",
            f"ip:{ip}" if ip else "",
        ):
            if not key:
                continue
            reason = self._blocklist.getIfPresent(key)
            if reason is not None:
                return reason
        return None

    def add_blocklist_entry(self, kind: str, value: str, reason: str) -> None:
        if kind not in ("account", "card", "ip"):
            raise ValueError("kind must be account, card, or ip")
        if not value:
            raise ValueError("value must not be blank")
        self._blocklist.put(f"{kind}:{value}", reason or f"{kind} blocked")

    def remove_blocklist_entry(self, kind: str, value: str) -> None:
        self._blocklist.invalidate(f"{kind}:{value}")

    def blocklist_size(self) -> int:
        return int(self._blocklist.estimatedSize())

    # -------------------------------------------------------------- merchants

    def merchant_weight(self, category: str) -> float:
        key = (category or "retail").strip().lower() or "retail"
        cached = self._merchant_weights.getIfPresent(key)
        if cached is not None:
            return float(cached)
        weight = MERCHANT_WEIGHTS.get(key, 1.0)
        self._merchant_weights.put(key, weight)
        return weight

    # ------------------------------------------------------------- statistics

    @staticmethod
    def _stats_view(cache: object) -> dict[str, float | int]:
        stats = cache.stats()
        return {
            "requests": int(stats.requestCount()),
            "hits": int(stats.hitCount()),
            "misses": int(stats.missCount()),
            "hit_rate": round(float(stats.hitRate()), 4),
            "evictions": int(stats.evictionCount()),
        }

    def snapshot(self) -> dict[str, object]:
        return {
            "account_profiles": {
                "estimated_size": int(self._profiles.estimatedSize()),
                **self._stats_view(self._profiles),
            },
            "blocklist": {
                "estimated_size": int(self._blocklist.estimatedSize()),
                **self._stats_view(self._blocklist),
            },
            "merchant_weights": {
                "estimated_size": int(self._merchant_weights.estimatedSize()),
                **self._stats_view(self._merchant_weights),
            },
        }
