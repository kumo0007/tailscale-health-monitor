"""Persistent replay ledger for (device_id, report_id) pairs.

Crash-safety limitation
-----------------------
Entries are written after a report is accepted. If the process crashes after
accepting a report but before the replay record is durably flushed, a replay
of that same report_id may be accepted once after restart. This is preferred
over losing all replay protection on restart (pure in-memory LRU).
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ReplayLedger:
    path: Path
    retention_seconds: int = 600
    max_entries: int = 10_000
    _entries: dict[tuple[str, str], float] | None = None

    def _ensure_loaded(self) -> dict[tuple[str, str], float]:
        if self._entries is not None:
            return self._entries
        entries: dict[tuple[str, str], float] = {}
        if self.path.is_file():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                device_id = str(obj.get("device_id") or "")
                report_id = str(obj.get("report_id") or "").lower()
                seen_at = float(obj.get("seen_at") or 0)
                if device_id and report_id:
                    entries[(device_id, report_id)] = seen_at
        self._entries = entries
        return entries

    def cleanup(self, *, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        entries = self._ensure_loaded()
        cutoff = ts - self.retention_seconds
        stale = [k for k, seen in entries.items() if seen < cutoff]
        for key in stale:
            del entries[key]
        if len(entries) > self.max_entries:
            ordered = sorted(entries.items(), key=lambda kv: kv[1])
            for key, _ in ordered[: len(entries) - self.max_entries]:
                del entries[key]
        self._flush()

    def seen(self, device_id: str, report_id: str) -> bool:
        entries = self._ensure_loaded()
        return (device_id, report_id.lower()) in entries

    def record(
        self, device_id: str, report_id: str, *, now: float | None = None
    ) -> None:
        ts = time.time() if now is None else now
        entries = self._ensure_loaded()
        entries[(device_id, report_id.lower())] = ts
        self.cleanup(now=ts)

    def _flush(self) -> None:
        assert self._entries is not None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            json.dumps(
                {
                    "device_id": device_id,
                    "report_id": report_id,
                    "seen_at": seen_at,
                },
                separators=(",", ":"),
            )
            + "\n"
            for (device_id, report_id), seen_at in sorted(
                self._entries.items(), key=lambda kv: kv[1]
            )
        ]
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent), prefix=".replay-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.writelines(lines)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
