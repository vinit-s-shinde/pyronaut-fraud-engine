"""Scheduled maintenance that evicts stale rolling-window state."""

from datetime import datetime, timezone

from jakarta.inject import Singleton
from micronaut.scheduling.annotation import Scheduled

from .domain import EvictionReport
from .window_store import SlidingWindowStore


@Singleton
class WindowMaintenance:
    """Runs on Micronaut's scheduler every ten seconds, off request threads."""

    def __init__(self, store: SlidingWindowStore) -> None:
        self.store = store
        self.runs = 0
        self.last_report = EvictionReport()
        self.last_run_at: str | None = None

    @Scheduled(fixedRate="10s", initialDelay="10s")
    def evict_expired_windows(self) -> None:
        report = self.store.evict_expired()
        self.runs += 1
        self.last_report = report
        self.last_run_at = datetime.now(timezone.utc).isoformat()

    def snapshot(self) -> dict[str, object]:
        report = self.last_report
        return {
            "runs": self.runs,
            "last_run_at": self.last_run_at,
            "accounts_scanned": report.accounts_scanned,
            "accounts_evicted": report.accounts_evicted,
            "ips_evicted": report.ips_evicted,
            "events_evicted": report.events_evicted,
            "active_accounts": report.active_accounts,
            "active_ips": report.active_ips,
            "tracked_events": report.tracked_events,
        }
