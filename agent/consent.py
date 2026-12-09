"""Explicit visible consent and local revocation (no remote control)."""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

CONSENT_PROMPT = """\
Tailscale Health Monitor — local consent
----------------------------------------
This visible agent will periodically send READ-ONLY system health metrics
to your configured THM server over verified HTTPS (Tailscale).

Metrics (allowlist only):
  - OS name/version/build/arch
  - Hostname
  - System uptime
  - CPU percent
  - Memory total/used
  - Disk mount total/used

This agent will NOT:
  - Install a Windows service or start at login
  - Hide itself or run stealthily
  - Collect process lists, files, credentials, or browse data
  - Accept remote commands from the server

Type YES (all caps) to consent and begin reporting.
Type anything else to decline and exit.
"""

CONSENT_TEXT_FOR_HASH = (
    "THM v1 read-only health metrics over verified HTTPS; "
    "no process lists; no remote commands; no persistence."
)


def consent_text_hash() -> str:
    return hashlib.sha256(CONSENT_TEXT_FOR_HASH.encode("utf-8")).hexdigest()


@dataclass
class ConsentState:
    accepted: bool
    accepted_at: str | None
    text_hash: str | None
    revoked: bool = False


class ConsentGate:
    """Session consent + optional durable consent file (metadata only, no tokens)."""

    def __init__(
        self,
        consent_file: Path | None,
        *,
        input_fn: Callable[[str], str] | None = None,
        require_file: bool = True,
    ) -> None:
        self.consent_file = consent_file
        self._input = input_fn or input
        self.require_file = require_file
        self._lock = threading.RLock()
        self._session_ok = False
        self._revoked = False

    def is_active(self) -> bool:
        with self._lock:
            if self._revoked or not self._session_ok:
                return False
            if self.require_file and self.consent_file is not None:
                state = self._read_file()
                if not state.accepted or state.revoked:
                    return False
                if state.text_hash != consent_text_hash():
                    return False
            return True

    def revoke(self, *, reason: str = "user") -> None:
        with self._lock:
            self._revoked = True
            self._session_ok = False
            if self.consent_file is not None:
                self._write_file(
                    ConsentState(
                        accepted=False,
                        accepted_at=None,
                        text_hash=consent_text_hash(),
                        revoked=True,
                    )
                )

    def prompt_and_accept(self) -> bool:
        """Interactive YES gate. Must be called before any reporting in a session."""
        print(CONSENT_PROMPT, flush=True)
        answer = self._input("Consent> ").strip()
        if answer != "YES":
            with self._lock:
                self._session_ok = False
                self._revoked = False
            return False
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            self._revoked = False
            self._session_ok = True
            if self.consent_file is not None:
                self.consent_file.parent.mkdir(parents=True, exist_ok=True)
                self._write_file(
                    ConsentState(
                        accepted=True,
                        accepted_at=now,
                        text_hash=consent_text_hash(),
                        revoked=False,
                    )
                )
        return True

    def _read_file(self) -> ConsentState:
        path = self.consent_file
        assert path is not None
        if not path.is_file():
            return ConsentState(False, None, None, revoked=False)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return ConsentState(False, None, None, revoked=True)
        return ConsentState(
            accepted=bool(data.get("accepted")),
            accepted_at=str(data.get("accepted_at") or "") or None,
            text_hash=str(data.get("text_hash") or "") or None,
            revoked=bool(data.get("revoked")),
        )

    def _write_file(self, state: ConsentState) -> None:
        path = self.consent_file
        assert path is not None
        payload = {
            "accepted": state.accepted,
            "accepted_at": state.accepted_at,
            "text_hash": state.text_hash,
            "revoked": state.revoked,
            "note": "No device tokens are stored in this file.",
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
