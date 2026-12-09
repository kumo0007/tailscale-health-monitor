"""Report ingestion service (HTTP-agnostic; no network I/O).

Acceptance concurrency
----------------------
The replay-check → intent-audit → store → replay-record → final-audit → 202
critical section is serialized with an ``asyncio.Lock`` **per process**.
This prevents concurrent duplicate acceptance of the same ``report_id`` inside
one server process. It does **not** coordinate across multiple processes or
hosts; multi-instance deployments need an external shared lock/ledger.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from shared.auth_crypto import token_shape_ok
from shared.schema import SchemaError, validate_report_bytes

from server.audit import AuditLogger
from server.devices import DeviceRegistry
from server.file_acl import AclHardeningError
from server.rate_limit import RateLimiter
from server.replay import ReplayLedger
from server.reports import ReportStore
from server.safe_compare import constant_time_str_eq

_BEARER_RE = re.compile(r"^bearer\s+(.+)$", re.IGNORECASE)

# Generic body for audit/disk unavailability — no paths or ACL details.
_UNAVAILABLE = {"ok": False, "error": "unavailable"}


@dataclass
class ServiceResult:
    status: int
    body: dict[str, Any]
    event: str


@dataclass
class ReportService:
    devices: DeviceRegistry
    store: ReportStore
    replay: ReplayLedger
    audit: AuditLogger
    limiter: RateLimiter
    max_body_bytes: int
    timestamp_skew_seconds: int
    device_report_min_interval_seconds: int
    health_enabled: bool
    health_token: str
    _accept_lock: asyncio.Lock | None = field(default=None, init=False, repr=False)
    _accept_loop_id: int | None = field(default=None, init=False, repr=False)

    def _acceptance_lock(self) -> asyncio.Lock:
        """Process-local accept lock bound to the current event loop."""
        loop = asyncio.get_running_loop()
        loop_id = id(loop)
        if self._accept_lock is None or self._accept_loop_id != loop_id:
            self._accept_lock = asyncio.Lock()
            self._accept_loop_id = loop_id
        return self._accept_lock

    def _unavailable(self, event: str = "audit_unavailable") -> ServiceResult:
        return ServiceResult(503, dict(_UNAVAILABLE), event)

    def _audit(
        self,
        event: str,
        *,
        device_id: str | None = None,
        remote_ip: str | None = None,
        result: str | None = None,
        detail: str | None = None,
        now: float | None = None,
    ) -> bool:
        """Record an audit event. False means readiness lost or write failed."""
        try:
            return bool(
                self.audit.log(
                    event,
                    device_id=device_id,
                    remote_ip=remote_ip,
                    result=result,
                    detail=detail,
                    now=now,
                )
            )
        except AclHardeningError:
            # Belt-and-suspenders: log() should not raise ACL errors anymore.
            return False

    async def handle_health(
        self, *, health_header: str | None, remote_ip: str
    ) -> ServiceResult:
        if not self.audit.ready:
            return self._unavailable()

        if not self.health_enabled:
            if not self._audit(
                "health_fail",
                remote_ip=remote_ip,
                result="disabled",
                detail="health disabled",
            ):
                return self._unavailable()
            return ServiceResult(404, {"ok": False}, "health_fail")
        try:
            ok = bool(self.health_token) and constant_time_str_eq(
                health_header, self.health_token
            )
        except Exception:  # noqa: BLE001 — never 500 on health auth
            ok = False
        if not ok:
            if not self._audit(
                "health_fail",
                remote_ip=remote_ip,
                result="unauthorized",
                detail="health auth failed",
            ):
                return self._unavailable()
            return ServiceResult(401, {"ok": False}, "health_fail")
        if not self._audit("health_ok", remote_ip=remote_ip, result="ok"):
            return self._unavailable()
        return ServiceResult(200, {"ok": True}, "health_ok")

    async def handle_report(
        self,
        *,
        remote_ip: str,
        authorization: str | None,
        device_id_header: str | None,
        body: bytes,
        content_length: int | None = None,
        now: datetime | None = None,
        use_try_argon2: bool = True,
    ) -> ServiceResult:
        ts_now = now or datetime.now(timezone.utc)
        now_epoch = ts_now.timestamp()

        # Fail closed before auth, schema, Argon2, or mutations.
        if not self.audit.ready:
            return self._unavailable()

        if not self.audit.disk_ok():
            if self.audit.ready:
                self._audit(
                    "report_rejected",
                    remote_ip=remote_ip,
                    result="disk_full",
                    detail="insufficient disk",
                    now=now_epoch,
                )
            return ServiceResult(503, dict(_UNAVAILABLE), "disk_full")

        # 1) Source-IP rate limit (before body/auth/Argon2)
        if not self.limiter.allow_ip(remote_ip, now=now_epoch):
            if not self._audit(
                "rate_limited",
                remote_ip=remote_ip,
                result="ip",
                detail="ip rate limit",
                now=now_epoch,
            ):
                return self._unavailable()
            return ServiceResult(429, {"ok": False, "error": "rate_limited"}, "rate_limited")

        # 2) Request size before parse / Argon2
        if content_length is not None and content_length > self.max_body_bytes:
            if not self._audit(
                "schema_reject",
                remote_ip=remote_ip,
                result="too_large",
                detail="content-length",
                now=now_epoch,
            ):
                return self._unavailable()
            return ServiceResult(413, {"ok": False, "error": "too_large"}, "too_large")
        if len(body) > self.max_body_bytes:
            if not self._audit(
                "schema_reject",
                remote_ip=remote_ip,
                result="too_large",
                detail="body",
                now=now_epoch,
            ):
                return self._unavailable()
            return ServiceResult(413, {"ok": False, "error": "too_large"}, "too_large")

        # 3) Cheap header checks
        device_id = (device_id_header or "").strip()
        token = _extract_bearer(authorization)
        if not device_id or not token or not token_shape_ok(device_id, token):
            self.limiter.record_auth_failure(remote_ip, device_id or None, now=now_epoch)
            if not self._audit(
                "auth_fail",
                device_id=device_id or None,
                remote_ip=remote_ip,
                result="malformed",
                detail="bad auth headers",
                now=now_epoch,
            ):
                return self._unavailable()
            return ServiceResult(401, {"ok": False, "error": "unauthorized"}, "auth_fail")

        # 4) Auth-failure limits before Argon2
        if self.limiter.auth_limited(remote_ip, device_id, now=now_epoch):
            if not self._audit(
                "rate_limited",
                device_id=device_id,
                remote_ip=remote_ip,
                result="auth_failures",
                detail="auth failure limit",
                now=now_epoch,
            ):
                return self._unavailable()
            return ServiceResult(429, {"ok": False, "error": "rate_limited"}, "rate_limited")

        # Snapshot latest report before any mutation attempt
        previous = self.store.get(device_id)

        # 5–6) Bounded Argon2 verify
        def _verify() -> str:
            return self.devices.verify(device_id, token)

        if use_try_argon2:
            acquired, outcome = await self.limiter.try_run_argon2(_verify)
            if not acquired:
                if not self._audit(
                    "rate_limited",
                    device_id=device_id,
                    remote_ip=remote_ip,
                    result="argon2_capacity",
                    detail="argon2 concurrency limit",
                    now=now_epoch,
                ):
                    return self._unavailable()
                return ServiceResult(
                    429, {"ok": False, "error": "rate_limited"}, "rate_limited"
                )
            auth_result = outcome
        else:
            auth_result = await self.limiter.run_argon2(_verify)

        if auth_result != "ok":
            self.limiter.record_auth_failure(remote_ip, device_id, now=now_epoch)
            # Generic audit result — do not expose unknown/revoked/bad_token.
            if not self._audit(
                "auth_fail",
                device_id=device_id,
                remote_ip=remote_ip,
                result="unauthorized",
                detail="device auth failed",
                now=now_epoch,
            ):
                return self._unavailable()
            return ServiceResult(401, {"ok": False, "error": "unauthorized"}, "auth_fail")

        if not self._audit(
            "auth_ok",
            device_id=device_id,
            remote_ip=remote_ip,
            result="ok",
            now=now_epoch,
        ):
            return self._unavailable()

        # 7) Schema (unknown fields / structure)
        try:
            report = validate_report_bytes(body)
        except SchemaError as exc:
            if not self._audit(
                "schema_reject",
                device_id=device_id,
                remote_ip=remote_ip,
                result="schema",
                detail=str(exc)[:200],
                now=now_epoch,
            ):
                return self._unavailable()
            return ServiceResult(400, {"ok": False, "error": "invalid_report"}, "schema_reject")

        if report["device_id"] != device_id:
            if not self._audit(
                "schema_reject",
                device_id=device_id,
                remote_ip=remote_ip,
                result="device_mismatch",
                detail="body device_id mismatch",
                now=now_epoch,
            ):
                return self._unavailable()
            return ServiceResult(400, {"ok": False, "error": "invalid_report"}, "schema_reject")

        # 8) Timestamp skew
        created = datetime.fromisoformat(report["created_at"].replace("Z", "+00:00"))
        skew = abs((created - ts_now).total_seconds())
        if skew > self.timestamp_skew_seconds:
            if not self._audit(
                "schema_reject",
                device_id=device_id,
                remote_ip=remote_ip,
                result="skew",
                detail=f"skew={skew:.1f}s",
                now=now_epoch,
            ):
                return self._unavailable()
            return ServiceResult(400, {"ok": False, "error": "timestamp_skew"}, "skew")

        # Soft monotonic check vs last accepted
        if previous is not None:
            try:
                prev_created = datetime.fromisoformat(
                    str(previous.get("created_at")).replace("Z", "+00:00")
                )
                if created < prev_created and (prev_created - created).total_seconds() > (
                    self.timestamp_skew_seconds
                ):
                    if not self._audit(
                        "schema_reject",
                        device_id=device_id,
                        remote_ip=remote_ip,
                        result="stale",
                        detail="created_at older than latest",
                        now=now_epoch,
                    ):
                        return self._unavailable()
                    return ServiceResult(400, {"ok": False, "error": "stale_report"}, "stale")
            except Exception:  # noqa: BLE001
                pass

        # Min interval between accepts
        if previous is not None:
            try:
                prev_created = datetime.fromisoformat(
                    str(previous.get("created_at")).replace("Z", "+00:00")
                )
                delta = (created - prev_created).total_seconds()
                if 0 <= delta < self.device_report_min_interval_seconds:
                    if not self._audit(
                        "rate_limited",
                        device_id=device_id,
                        remote_ip=remote_ip,
                        result="device_interval",
                        detail="min interval",
                        now=now_epoch,
                    ):
                        return self._unavailable()
                    return ServiceResult(
                        429, {"ok": False, "error": "rate_limited"}, "rate_limited"
                    )
            except Exception:  # noqa: BLE001
                pass

        # 9–10) Serialize accept critical section (process-local asyncio.Lock).
        # Auth/Argon2/schema above run without this lock.
        async with self._acceptance_lock():
            self.replay.cleanup(now=now_epoch)
            if self.replay.seen(device_id, report["report_id"]):
                if not self._audit(
                    "replay",
                    device_id=device_id,
                    remote_ip=remote_ip,
                    result="duplicate",
                    detail=report["report_id"],
                    now=now_epoch,
                ):
                    return self._unavailable()
                return ServiceResult(409, {"ok": False, "error": "replay"}, "replay")

            if not self.audit.ready:
                return self._unavailable()

            # Intent audit: durable accept not yet committed.
            if not self._audit(
                "report_accept_intent",
                device_id=device_id,
                remote_ip=remote_ip,
                result="pending",
                detail=report["report_id"],
                now=now_epoch,
            ):
                return self._unavailable()

            try:
                self.store.put_latest(device_id, report)
                self.replay.record(device_id, report["report_id"], now=now_epoch)
            except Exception:
                # Do not claim final acceptance; leave lock via context manager.
                self._audit(
                    "report_accept_failed",
                    device_id=device_id,
                    remote_ip=remote_ip,
                    result="commit_error",
                    detail=report["report_id"],
                    now=now_epoch,
                )
                return self._unavailable("accept_commit_failed")

            # Final acceptance audit only after store + replay commit.
            if not self._audit(
                "report_accepted",
                device_id=device_id,
                remote_ip=remote_ip,
                result="ok",
                detail=report["report_id"],
                now=now_epoch,
            ):
                # Committed but unaudited final event: refuse 202; retry → 409.
                return self._unavailable()

            return ServiceResult(
                202,
                {"ok": True, "report_id": report["report_id"]},
                "report_accepted",
            )


def _extract_bearer(authorization: str | None) -> str:
    if not authorization:
        return ""
    match = _BEARER_RE.match(authorization.strip())
    if not match:
        return ""
    return match.group(1).strip()
