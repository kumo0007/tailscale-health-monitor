"""JSONL audit logging with redaction, retention, disk-full, and ACL hardening.

ACL failure policy (fail-closed, observable)
--------------------------------------------
``AuditLogger.prepare()`` must succeed before any audit append. Preparation
creates the audit directory and empty/existing audit file, hardens and verifies
both, then sets ``prepared``.

* ``log()`` refuses to append unless ``prepared`` is true (never writes before
  file ACL verification).
* ACL failures raise ``AclHardeningError`` from ``prepare()``, or return
  ``False`` from ``log()`` with readiness invalidated — never silent success.
* ``ready`` is the thread-safe gate used by request handlers (fail closed).
* Retention temps are hardened before audit content is written into them;
  the final file is re-hardened after ``os.replace``.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from server.file_acl import AclHardeningError, harden_audit_path
from shared.redact import redact_mapping, redact_text


DiskUsage = Callable[[str | os.PathLike[str]], object]


@dataclass
class AuditLogger:
    path: Path
    retention_days: int = 30
    max_bytes: int = 104_857_600
    min_free_disk_bytes: int = 104_857_600
    disk_usage: DiskUsage = shutil.disk_usage
    _disk_full: bool = False
    _warned_stderr: bool = False
    _acl_applied: bool = False
    _dir_acl_applied: bool = False
    _prepared: bool = False
    last_acl_error: str | None = None
    # Optional injectable for tests.
    _harden: Callable[..., None] = field(default=harden_audit_path, repr=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)

    @property
    def prepared(self) -> bool:
        with self._lock:
            return self._prepared

    @property
    def acl_applied(self) -> bool:
        with self._lock:
            return self._acl_applied and self._dir_acl_applied and self._prepared

    @property
    def ready(self) -> bool:
        """True only when prepare succeeded and no later ACL/retention invalidation."""
        with self._lock:
            return bool(
                self._prepared and self._acl_applied and self._dir_acl_applied
            )

    def _invalidate(self, reason: str) -> None:
        """Mark audit storage not ready (caller must hold ``_lock``)."""
        self._prepared = False
        self._acl_applied = False
        self._dir_acl_applied = False
        self.last_acl_error = reason

    def disk_ok(self) -> bool:
        usage = self.disk_usage(self.path.parent if self.path.parent.exists() else Path("."))
        free = int(getattr(usage, "free"))
        ok = free >= self.min_free_disk_bytes
        self._disk_full = not ok
        return ok

    def prepare(self) -> None:
        """Create audit storage and harden/verify ACLs before any append.

        Raises ``AclHardeningError`` (or wraps ``OSError``) on any failure.
        Concurrent callers serialize on ``_lock``; successful preparation is
        idempotent.
        """
        with self._lock:
            if self._prepared:
                return
            try:
                parent = self.path.parent
                parent.mkdir(parents=True, exist_ok=True)
                self._harden(parent, is_dir=True)
                self._dir_acl_applied = True

                if self.path.exists():
                    if not self.path.is_file():
                        raise AclHardeningError(
                            f"audit path exists but is not a file: {self.path}"
                        )
                else:
                    # Empty file only — no audit event content.
                    self.path.touch()

                self._harden(self.path, is_dir=False)
                self._acl_applied = True
                self._prepared = True
                self.last_acl_error = None
            except AclHardeningError as exc:
                self._invalidate(str(exc))
                raise
            except OSError as exc:
                self._invalidate(str(exc))
                raise AclHardeningError(
                    f"audit storage preparation failed: {exc}"
                ) from exc

    def _protect_path(self, target: Path, *, is_dir: bool) -> None:
        self._harden(target, is_dir=is_dir)

    def log(
        self,
        event: str,
        *,
        device_id: str | None = None,
        remote_ip: str | None = None,
        result: str | None = None,
        detail: str | None = None,
        now: float | None = None,
    ) -> bool:
        """Append one audit line.

        Returns False if storage is not prepared, disk-full policy blocks
        writes, or a post-write retention ACL failure is surfaced via raise.
        Never appends before successful ``prepare()``.
        """
        with self._lock:
            if not self._prepared:
                self.last_acl_error = "audit storage not prepared"
                print(
                    "THM audit: refusing write — audit storage not prepared",
                    flush=True,
                )
                return False

            if not self.disk_ok():
                if not self._warned_stderr:
                    print(
                        "THM audit: disk free space below minimum; refusing writes",
                        flush=True,
                    )
                    self._warned_stderr = True
                return False

            ts = datetime.fromtimestamp(
                time.time() if now is None else now, tz=timezone.utc
            ).isoformat().replace("+00:00", "Z")
            record = {
                "ts": ts,
                "event": event,
                "device_id": device_id,
                "remote_ip": remote_ip,
                "result": result,
                "detail": redact_text(detail or ""),
            }
            safe = redact_mapping({k: v for k, v in record.items() if v is not None})
            line = json.dumps(safe, separators=(",", ":")) + "\n"

            try:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line)
                    handle.flush()
                self.enforce_retention(now=now)
            except AclHardeningError as exc:
                self._invalidate(str(exc))
                print(f"THM audit: ACL failure during write/retention: {exc}", flush=True)
                return False
            except OSError as exc:
                self._invalidate(f"audit write failed: {exc}")
                print(f"THM audit: write failed: {exc}", flush=True)
                return False
            return True

    def enforce_retention(self, *, now: float | None = None) -> None:
        """Stream-filter the audit file with bounded memory; fail closed on errors.

        Temporary files are ACL-hardened before any retained audit content is
        written into them. Must only run after successful ``prepare()`` (held
        under ``_lock`` when called from ``log()``).
        """
        if not self._prepared:
            raise AclHardeningError("audit storage not prepared")
        if not self.path.is_file():
            return

        cutoff = None
        if self.retention_days > 0:
            cutoff = (time.time() if now is None else now) - self.retention_days * 86400

        # If under both limits, skip rewrite.
        size = self.path.stat().st_size
        if cutoff is None and size <= self.max_bytes:
            return
        if cutoff is None and self.max_bytes <= 0:
            return

        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=".audit-", suffix=".tmp")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            # Harden empty temp before copying any audit content into it.
            self._protect_path(tmp_path, is_dir=False)

            kept = 0
            with tmp_path.open("w", encoding="utf-8") as out_handle:
                with self.path.open("r", encoding="utf-8", errors="replace") as in_handle:
                    for line in in_handle:
                        raw = line.strip()
                        if not raw:
                            continue
                        try:
                            obj = json.loads(raw)
                        except json.JSONDecodeError:
                            # Drop malformed lines (existing policy).
                            continue
                        if cutoff is not None:
                            try:
                                ts = str(obj.get("ts") or "")
                                parsed = datetime.fromisoformat(
                                    ts.replace("Z", "+00:00")
                                ).timestamp()
                                if parsed < cutoff:
                                    continue
                            except Exception:
                                continue
                        out_handle.write(json.dumps(obj, separators=(",", ":")) + "\n")
                        kept += 1

            # Size cap: if still too large, keep a trailing byte window via second stream.
            if self.max_bytes > 0 and tmp_path.stat().st_size > self.max_bytes:
                self._trim_tmp_to_max_bytes(tmp_path)

            os.replace(tmp_path, self.path)
            # Replacement creates a new file; re-apply and verify ACL (fail closed).
            try:
                self._protect_path(self.path, is_dir=False)
                self._acl_applied = True
                self.last_acl_error = None
            except AclHardeningError as exc:
                self._invalidate(str(exc))
                raise
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            # Preserve original audit log on failure (except after successful replace).
            raise

    def _trim_tmp_to_max_bytes(self, tmp_path: Path) -> None:
        data_size = tmp_path.stat().st_size
        if data_size <= self.max_bytes:
            return
        fd2, tmp2_name = tempfile.mkstemp(
            dir=str(tmp_path.parent), prefix=".audit-trim-", suffix=".tmp"
        )
        os.close(fd2)
        tmp2 = Path(tmp2_name)
        try:
            self._protect_path(tmp2, is_dir=False)
            with tmp_path.open("rb") as src, tmp2.open("wb") as dst:
                src.seek(max(0, data_size - self.max_bytes))
                # Align to next newline
                src.readline()
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            os.replace(tmp2, tmp_path)
            # Re-verify ACL on the replaced temp path before it becomes the audit file.
            self._protect_path(tmp_path, is_dir=False)
        except Exception:
            if tmp2.exists():
                tmp2.unlink(missing_ok=True)
            raise

    @property
    def is_disk_full(self) -> bool:
        return self._disk_full
