"""Incremental JSON log reader for Zeek conn.log and Suricata eve.json.

Features:
- Handles missing log files gracefully without crashing.
- Handles log rotation / truncation by resetting byte offset.
- Handles malformed JSON lines and skips them while recording counters.
- Tracks exact byte offsets per file to avoid re-reading duplicate lines.
- Supports Zeek JSON format and Suricata EVE JSON format.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

logger = logging.getLogger(__name__)


@dataclass
class ReadStats:
    """Diagnostic counters for a single log reader."""

    path: str
    lines_read: int = 0
    valid_records: int = 0
    malformed_lines: int = 0
    offset_bytes: int = 0
    file_exists: bool = False
    last_error: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class JsonLogTailer:
    """Stateful incremental reader for newline-delimited JSON sensor logs."""

    def __init__(self, path: Path, source: str, start_at_beginning: bool = True) -> None:
        self.path = Path(path)
        self.source = source
        self._offset = 0
        self._inode: int | None = None
        self._start_at_beginning = start_at_beginning
        self._initialized = False
        self.stats = ReadStats(path=str(self.path))

    def reset(self) -> None:
        """Reset reader offset back to start of file."""
        self._offset = 0
        self._inode = None
        self._initialized = False
        self.stats = ReadStats(path=str(self.path))

    def read_new_records(self, max_records: int = 500) -> list[dict[str, Any]]:
        """Read up to `max_records` newly appended JSON objects from the log file."""
        records: list[dict[str, Any]] = []
        if not self.path.is_file():
            self.stats.file_exists = False
            return records

        self.stats.file_exists = True
        try:
            stat = self.path.stat()
            current_inode = getattr(stat, "st_ino", None)

            # Detect log rotation or file truncation
            if self._initialized:
                if (self._inode is not None and current_inode != self._inode) or (
                    stat.st_size < self._offset
                ):
                    logger.info("Log rotation/truncation detected for %s; resetting offset.", self.path)
                    self._offset = 0
            else:
                self._initialized = True
                if not self._start_at_beginning:
                    self._offset = stat.st_size

            self._inode = current_inode

            with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self._offset)
                for _ in range(max_records):
                    line_pos = fh.tell()
                    line = fh.readline()
                    if not line:
                        break
                    # Wait for newline if writer is mid-line
                    if not line.endswith("\n") and fh.tell() == stat.st_size:
                        fh.seek(line_pos)
                        break

                    self._offset = fh.tell()
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        # Zeek TSV header comments are skipped safely
                        continue

                    self.stats.lines_read += 1
                    try:
                        payload = json.loads(stripped)
                        if not isinstance(payload, dict):
                            self.stats.malformed_lines += 1
                            continue
                        self.stats.valid_records += 1
                        records.append(payload)
                    except json.JSONDecodeError:
                        self.stats.malformed_lines += 1
                        logger.warning(
                            "Malformed JSON line in %s at offset %d",
                            self.path,
                            line_pos,
                        )

            self.stats.offset_bytes = self._offset
            self.stats.last_error = None
        except OSError as exc:
            self.stats.last_error = str(exc)
            logger.error("Failed reading log %s: %s", self.path, exc)

        return records

    @staticmethod
    def parse_json_lines(content: str) -> tuple[list[dict[str, Any]], int]:
        """Parse uploaded/replayed JSONL content, returning (records, malformed_count)."""
        records: list[dict[str, Any]] = []
        malformed = 0
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
                else:
                    malformed += 1
            except json.JSONDecodeError:
                malformed += 1
        return records, malformed


def iter_json_file(path: Path) -> Iterator[dict[str, Any]]:
    """Stream valid JSON records from a file for offline batch evaluation."""
    with Path(path).open("r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    yield obj
            except json.JSONDecodeError:
                continue

