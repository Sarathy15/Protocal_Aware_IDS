"""Real-time event ingestion processor with bounded deduplication cache."""

from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass
from typing import Any

from backend.ingestion.event_normalizer import UnifiedEvent, normalize_event
from backend.ingestion.event_validator import validate_raw_event

logger = logging.getLogger(__name__)


@dataclass
class BatchIngestionResult:
    """Summary of processing a batch of raw sensor events."""

    events: list[UnifiedEvent]
    accepted: int = 0
    duplicates_skipped: int = 0
    invalid_skipped: int = 0
    errors: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.errors is None:
            self.errors = []


class EventProcessor:
    """Validates, deduplicates, and normalizes raw Zeek/Suricata JSON events."""

    def __init__(self, max_seen_fingerprints: int = 50_000) -> None:
        self._max_seen = max_seen_fingerprints
        self._seen_set: set[str] = set()
        self._seen_queue: deque[str] = deque()
        self.total_accepted = 0
        self.total_duplicates = 0
        self.total_invalid = 0

    def _remember(self, fingerprint: str) -> bool:
        """Return True if fingerprint is new; False if duplicate."""
        if fingerprint in self._seen_set:
            return False
        if len(self._seen_queue) >= self._max_seen:
            evicted = self._seen_queue.popleft()
            self._seen_set.discard(evicted)
        self._seen_set.add(fingerprint)
        self._seen_queue.append(fingerprint)
        return True

    def preload_fingerprints(self, fingerprints: list[str]) -> None:
        """Seed deduplication cache with existing DB fingerprints on startup."""
        for fp in fingerprints:
            if fp:
                self._remember(fp)

    def process_record(self, source: str, raw: dict[str, Any]) -> tuple[UnifiedEvent | None, str]:
        """Process one raw record; returns (event_or_none, status_tag)."""
        is_valid, error = validate_raw_event(source, raw)
        if not is_valid:
            self.total_invalid += 1
            logger.debug("Rejected invalid %s event: %s", source, error)
            return None, f"invalid:{error}"

        try:
            event = normalize_event(source, raw)
        except Exception as exc:  # pragma: no cover - defensive
            self.total_invalid += 1
            logger.warning("Normalization failure for %s event: %s", source, exc)
            return None, f"error:{exc}"

        if not self._remember(event.fingerprint):
            self.total_duplicates += 1
            return None, "duplicate"

        self.total_accepted += 1
        return event, "accepted"

    def process_batch(self, source: str, records: list[dict[str, Any]]) -> BatchIngestionResult:
        """Process a batch of raw records and return accepted UnifiedEvents with stats."""
        result = BatchIngestionResult(events=[])
        for rec in records:
            event, status = self.process_record(source, rec)
            if event is not None:
                result.events.append(event)
                result.accepted += 1
            elif status == "duplicate":
                result.duplicates_skipped += 1
            else:
                result.invalid_skipped += 1
                if len(result.errors) < 20:
                    result.errors.append(status)
        return result

