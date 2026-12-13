"""In-process TTL caches for account profiles, blocklists, and merchant risk.

Caffeine (from Micronaut's ``micronaut-cache-caffeine`` module) is the primary
backend. GraalPy reaches it through host interop, which needs the Caffeine
package registered for reflection in a native image: without that metadata the
class symbol resolves but its members stay hidden from Python. When Caffeine is
unreachable the cache degrades to a pure-Python TTL cache with the same
contract, so the application still starts and scores. Either way the data stays
inside this process: no Redis, no database, no network hop.
"""

import threading
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass

from jakarta.inject import Singleton

from .domain import AccountProfile

PROFILE_TTL_SECONDS = 15 * 60
BLOCKLIST_TTL_SECONDS = 5 * 60
MERCHANT_TTL_SECONDS = 60 * 60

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


def _caffeine_cache_factory() -> Callable[[int, int], object]:
    """Build a ``(maximum_size, ttl_seconds) -> cache`` factory or raise.

    The probe cache exercises every interop call this application makes. A
    native image compiled without the Caffeine package-preservation flag fails
    here instead of failing later on a request thread.
    """

    import java

    caffeine = java.type("com.github.benmanes.caffeine.cache.Caffeine")
    duration = java.type("java.time.Duration")

    def build(maximum_size: int, ttl_seconds: int) -> object:
        return (
            caffeine.newBuilder()
            .maximumSize(maximum_size)
            .expireAfterWrite(duration.ofSeconds(ttl_seconds))
            .recordStats()
            .build()
        )

    probe = build(1, 1)
    probe.put("probe", "probe")
    if probe.getIfPresent("probe") != "probe":
        raise RuntimeError("Caffeine host interop returned an unusable cache")
    return build


@dataclass(frozen=True)
class _TtlStats:
    """The subset of Caffeine's ``CacheStats`` this application reads."""

    requests: int
    hits: int
    misses: int
    evictions: int

    def requestCount(self) -> int:
        return self.requests

    def hitCount(self) -> int:
        return self.hits

    def missCount(self) -> int:
        return self.misses

    def evictionCount(self) -> int:
        return self.evictions

    def hitRate(self) -> float:
        if self.requests == 0:
            return 1.0
        return self.hits / self.requests


class _TtlCache:
    """Minimal thread-safe TTL cache with Caffeine's method names.

    Used only when host interop to Caffeine is unavailable, for example in a
    native image built without the package-preservation metadata.
    """

    def __init__(
        self,
        maximum_size: int,
        ttl_seconds: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._maximum_size = maximum_size
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: dict[object, tuple[float, object]] = {}
        self._requests = 0
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def _drop_if_expired(self, key: object, now: float) -> bool:
        entry = self._entries.get(key)
        if entry is None:
            return False
        if entry[0] > now:
            return False
        del self._entries[key]
        self._evictions += 1
        return True

    def getIfPresent(self, key: object) -> object | None:
        now = self._clock()
        with self._lock:
            self._requests += 1
            if self._drop_if_expired(key, now):
                self._misses += 1
                return None
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return None
            self._hits += 1
            return entry[1]

    def put(self, key: object, value: object) -> None:
        now = self._clock()
        with self._lock:
            self._drop_if_expired(key, now)
            self._entries[key] = (now + self._ttl_seconds, value)
            while len(self._entries) > self._maximum_size:
                del self._entries[next(iter(self._entries))]
                self._evictions += 1

    def invalidate(self, key: object) -> None:
        with self._lock:
            self._entries.pop(key, None)

    def estimatedSize(self) -> int:
        now = self._clock()
        with self._lock:
            stale = [key for key, entry in self._entries.items() if entry[0] <= now]
            for key in stale:
                del self._entries[key]
                self._evictions += 1
            return len(self._entries)

    def stats(self) -> _TtlStats:
        with self._lock:
            return _TtlStats(
                requests=self._requests,
                hits=self._hits,
                misses=self._misses,
                evictions=self._evictions,
            )


@Singleton
class RiskProfileCache:
    """TTL caches shared by every request thread.

    Backed by Caffeine when GraalPy can reach it, otherwise by ``_TtlCache``.
    ``backend`` and ``backend_error`` make the active choice visible through
    ``/health`` and ``/api/v1/stats``.
    """

    def __init__(self) -> None:
        self.backend = "caffeine"
        self.backend_error: str | None = None
        build: Callable[[int, int], object] | None = None
        try:
            build = _caffeine_cache_factory()
        except Exception as exc:  # host interop or missing reflection metadata
            self.backend = "python-ttl"
            self.backend_error = f"{type(exc).__name__}: {exc}"

        if build is not None:
            self._profiles = build(10_000, PROFILE_TTL_SECONDS)
            self._blocklist = build(50_000, BLOCKLIST_TTL_SECONDS)
            self._merchant_weights = build(1_000, MERCHANT_TTL_SECONDS)
        else:
            self._profiles = _TtlCache(10_000, PROFILE_TTL_SECONDS)
            self._blocklist = _TtlCache(50_000, BLOCKLIST_TTL_SECONDS)
            self._merchant_weights = _TtlCache(1_000, MERCHANT_TTL_SECONDS)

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
            "backend": self.backend,
            "backend_error": self.backend_error,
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
