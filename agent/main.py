"""Visible Windows console agent entrypoint (Phase 3).

No service install, no persistence, no stealth, no remote commands.
"""

from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from agent import __version__
from agent.config import (
    AgentPublicConfig,
    ConfigError,
    DeviceTokenSource,
    EnvFileDeviceTokenSource,
    load_agent_public_config,
)
from agent.consent import ConsentGate
from agent.report import ReportBuildError, build_report, encode_report
from agent.retry import RetryExhausted, RetryPolicy, send_with_retry
from agent.safe_log import safe_print
from agent.transport import HttpsReportClient, TransportError


STOP_COMMANDS = frozenset({"STOP", "QUIT", "EXIT", "REVOKE", "Q"})


class AgentSession:
    """One consent-gated reporting session. Restart requires new YES.

    Device tokens are loaded only after successful consent via ``token_source``.
    """

    def __init__(
        self,
        public_config: AgentPublicConfig,
        *,
        token_source: DeviceTokenSource | None = None,
        consent: ConsentGate | None = None,
        client: HttpsReportClient | None = None,
        client_factory: Callable[[AgentPublicConfig, str], HttpsReportClient] | None = None,
        input_fn: Callable[[str], str] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        stdin_watcher: bool = True,
        once: bool = False,
    ) -> None:
        self.public_config = public_config
        self.consent = consent or ConsentGate(public_config.consent_file)
        self._token_source = token_source
        self._client: HttpsReportClient | None = client
        self._client_factory = client_factory or _default_client_factory
        self._input = input_fn or input
        self._sleep = sleep
        self._stdin_watcher = stdin_watcher
        self._once = once
        self._stop_event = threading.Event()
        self._reports_sent = 0
        self._device_token: str | None = None
        self._secrets: tuple[str, ...] = ()

    @property
    def client(self) -> HttpsReportClient | None:
        return self._client

    @property
    def device_token(self) -> str | None:
        """Loaded token after consent; None before consent or if declined."""
        return self._device_token

    @property
    def reports_sent(self) -> int:
        return self._reports_sent

    def request_stop(self, *, reason: str = "user") -> None:
        self._stop_event.set()
        self.consent.revoke(reason=reason)
        safe_print(
            f"[thm] consent revoked ({reason}); reporting stopped.",
            secrets=self._secrets or None,
        )

    def should_continue(self) -> bool:
        if self._stop_event.is_set():
            return False
        return self.consent.is_active()

    def run(self) -> int:
        cfg = self.public_config
        safe_print(
            f"[thm] Tailscale Health Monitor agent v{__version__} (visible console)",
        )
        safe_print(
            f"[thm] target={cfg.server_url} device_id={cfg.device_id}",
        )
        safe_print(
            "[thm] TLS certificate verification is REQUIRED (private CA supported).",
        )
        if not self.consent.prompt_and_accept():
            safe_print("[thm] consent declined; exiting without reporting.")
            return 2

        # Credentials and transport only after explicit YES.
        if self._token_source is not None and self._device_token is None:
            try:
                token = self._token_source.load_token()
            except ConfigError as exc:
                safe_print(f"[thm] credential load error: {exc}")
                self.request_stop(reason="credential_load_failed")
                return 1
            except Exception as exc:  # noqa: BLE001
                safe_print(f"[thm] credential load failed: {exc}")
                self.request_stop(reason="credential_load_failed")
                return 1
            self._device_token = token
            self._secrets = (token,)

        if not self.should_continue():
            safe_print(
                "[thm] consent withdrawn before reporting; not transmitting.",
                secrets=self._secrets or None,
            )
            return 0

        if self._client is None:
            if self._device_token is None:
                safe_print("[thm] no credentials available; cannot report.")
                self.request_stop(reason="missing_credentials")
                return 1
            try:
                self._client = self._client_factory(cfg, self._device_token)
            except Exception as exc:  # noqa: BLE001
                safe_print(
                    f"[thm] HTTPS client setup failed: {exc}",
                    secrets=self._secrets,
                )
                self.request_stop(reason="client_setup_failed")
                return 1

        safe_print(
            "[thm] consent accepted. Type STOP (+Enter) to revoke and exit.",
            secrets=self._secrets or None,
        )
        if self._stdin_watcher:
            watcher = threading.Thread(target=self._watch_stdin, name="thm-stop", daemon=True)
            watcher.start()

        policy = RetryPolicy(
            max_attempts=cfg.max_attempts,
            initial_backoff_seconds=cfg.initial_backoff_seconds,
            max_backoff_seconds=cfg.max_backoff_seconds,
        )

        try:
            while self.should_continue():
                try:
                    self._send_one(policy)
                except ReportBuildError as exc:
                    safe_print(f"[thm] report build error: {exc}", secrets=self._secrets)
                    return 3
                except RetryExhausted as exc:
                    safe_print(f"[thm] give up after retries: {exc}", secrets=self._secrets)
                    if self._once:
                        self.request_stop(reason="once_failed")
                except TransportError as exc:
                    if not self.should_continue():
                        break
                    safe_print(f"[thm] transport error: {exc}", secrets=self._secrets)
                    if self._once:
                        self.request_stop(reason="once_failed")

                if not self.should_continue():
                    break
                self._interruptible_sleep(cfg.report_interval_seconds)
        finally:
            self._stop_event.set()
            if self.consent.is_active():
                self.consent.revoke(reason="session_end")
            safe_print(
                f"[thm] session ended. reports_sent={self._reports_sent}. "
                "Restart requires a new YES consent.",
                secrets=self._secrets or None,
            )
        return 0

    def _send_one(self, policy: RetryPolicy) -> None:
        if not self.should_continue():
            return
        if self._client is None:
            raise TransportError("HTTPS client not initialized", retryable=False)
        report = build_report(device_id=self.public_config.device_id)
        if not self.should_continue():
            return
        body = encode_report(report)
        safe_print(
            f"[thm] sending report_id={report['report_id']} bytes={len(body)}",
            secrets=self._secrets,
        )

        client = self._client

        def _send():
            if not self.should_continue():
                raise TransportError("cancelled", retryable=False)
            return client.post_report(body)

        result = send_with_retry(
            _send,
            policy,
            should_continue=self.should_continue,
            sleep=self._interruptible_sleep,
        )
        self._reports_sent += 1
        safe_print(
            f"[thm] accepted HTTP {result.status} report_id={report['report_id']}",
            secrets=self._secrets,
        )
        if self._once:
            self.request_stop(reason="once")

    def _interruptible_sleep(self, seconds: float) -> None:
        end = time.monotonic() + max(0.0, seconds)
        while time.monotonic() < end:
            if not self.should_continue():
                return
            self._sleep(min(0.25, end - time.monotonic()))

    def _watch_stdin(self) -> None:
        while not self._stop_event.is_set():
            try:
                line = self._input("")
            except EOFError:
                self.request_stop(reason="eof")
                return
            except Exception:
                self.request_stop(reason="stdin_error")
                return
            if line.strip().upper() in STOP_COMMANDS:
                self.request_stop(reason="stop_command")
                return


def _default_client_factory(
    public_config: AgentPublicConfig, device_token: str
) -> HttpsReportClient:
    return HttpsReportClient(
        public_config.server_url,
        device_id=public_config.device_id,
        device_token=device_token,
        tls_ca_file=public_config.tls_ca_file,
    )


def default_config_path() -> Path | None:
    """When frozen, prefer ``agent.secrets.json`` beside the executable.

    Secrets stay external (never bundled). Non-frozen runs keep the prior
    default of ``None`` (env and/or explicit ``--config``).
    """
    if not getattr(sys, "frozen", False):
        return None
    candidate = Path(sys.executable).resolve().parent / "agent.secrets.json"
    return candidate if candidate.is_file() else None


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="thm-agent" if getattr(sys, "frozen", False) else "python -m agent",
        description="THM visible consent-gated Windows health agent (Phase 3).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to agent JSON config (agent.secrets.json on the client; never bundled)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Send a single report after consent, then exit (still requires YES).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    config_path = args.config if args.config is not None else default_config_path()
    try:
        public = load_agent_public_config(config_path)
    except ConfigError as exc:
        safe_print(f"[thm] config error: {exc}")
        safe_print(
            "[thm] Set THM_DEVICE_ID / public settings first; "
            "THM_DEVICE_TOKEN is loaded only after YES consent."
        )
        if getattr(sys, "frozen", False):
            safe_print(
                "[thm] Packaged agent expects agent.secrets.json and certs\\ca.pem "
                "beside the executable (or pass --config)."
            )
        return 1

    token_source = EnvFileDeviceTokenSource(config_path=config_path, environ=None)
    session = AgentSession(
        public,
        token_source=token_source,
        once=bool(args.once),
    )
    return session.run()


if __name__ == "__main__":
    sys.exit(main())
