"""Latest-report-only storage with atomic replacement."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


class ReportStore:
    def __init__(self, store_dir: Path) -> None:
        self.store_dir = store_dir
        self.store_dir.mkdir(parents=True, exist_ok=True)

    def path_for(self, device_id: str) -> Path:
        # device_id is hex; safe as filename
        return self.store_dir / f"{device_id}.json"

    def get(self, device_id: str) -> dict[str, Any] | None:
        path = self.path_for(device_id)
        if not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def put_latest(self, device_id: str, report: dict[str, Any]) -> None:
        """Atomically replace the single latest report for the device."""
        path = self.path_for(device_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent), prefix=f".{device_id}-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

    def list_device_ids(self) -> list[str]:
        return sorted(p.stem for p in self.store_dir.glob("*.json"))
