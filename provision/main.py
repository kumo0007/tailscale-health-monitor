"""Offline provisioning CLI: python -m provision …"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from provision import __version__
from provision.agent_config import write_agent_config
from provision.display import diag, print_secrets_once
from provision.errors import ProvisionError
from provision.store import provision_device, revoke_device, rollback_new_device
from shared.constants import APPROVED_REPORT_URL
from shared.redact import redact_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m provision",
        description=(
            "THM Phase 4 offline device provisioning. "
            "Writes Argon2id hashes to the server registry; never starts the server/agent."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser(
        "create-device",
        help="Mint device_id/token, store Argon2id hash, optionally write agent config",
    )
    create.add_argument(
        "--devices-file",
        type=Path,
        default=Path("data/devices.json"),
        help="Server device registry path (hashes only)",
    )
    create.add_argument(
        "--agent-out",
        type=Path,
        default=None,
        help="Write client agent config (includes token; gitignore this path)",
    )
    create.add_argument(
        "--tls-ca-file",
        default="certs/ca.pem",
        help="CA PEM path recorded in agent config (cert generation is separate)",
    )
    create.add_argument(
        "--consent-file",
        default="data/consent.json",
        help="Consent metadata path recorded in agent config (never holds tokens)",
    )
    create.add_argument(
        "--server-url",
        default=APPROVED_REPORT_URL,
        help=f"Must be the approved URL (default {APPROVED_REPORT_URL})",
    )
    create.add_argument(
        "--show-token",
        action="store_true",
        default=True,
        help="Print device_id and token once to stdout (default: on)",
    )
    create.add_argument(
        "--no-show-token",
        action="store_false",
        dest="show_token",
        help="Do not print the token (requires --agent-out to retain client material)",
    )

    revoke = sub.add_parser("revoke-device", help="Mark a device revoked in the registry")
    revoke.add_argument("--device-id", required=True, help="32-hex device id")
    revoke.add_argument(
        "--devices-file",
        type=Path,
        default=Path("data/devices.json"),
        help="Server device registry path",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "create-device":
            return _cmd_create(args)
        if args.command == "revoke-device":
            return _cmd_revoke(args)
        parser.error(f"unknown command {args.command!r}")
        return 2
    except ProvisionError as exc:
        diag(f"[provision] error: {exc}")
        return 1
    except Exception as exc:  # noqa: BLE001 — never leak tokens via unexpected errors
        diag(f"[provision] unexpected error: {redact_text(str(exc))}")
        return 1


def _cmd_create(args: argparse.Namespace) -> int:
    """Create device with compensating revoke if agent-out fails.

    Consistency guarantee (not multi-file FS atomicity)
    ---------------------------------------------------
    1. Registry is updated atomically (temp + replace) with hash only.
    2. If ``--agent-out`` is requested and fails, the new device is revoked
       so it is not left *active*. Pre-existing registry entries are preserved.
    3. The plaintext token is printed only after registry success and, when
       requested, successful agent-out write.
    4. If compensating revoke fails, the error states that explicitly (no secrets).
    """
    if not args.show_token and args.agent_out is None:
        raise ProvisionError(
            "refusing to create a device with neither --show-token nor --agent-out "
            "(plaintext token would be lost)"
        )

    diag(f"[provision] creating device in {args.devices_file}")
    result = provision_device(args.devices_file)
    secrets = [result.device_token]
    diag(
        f"[provision] stored Argon2id hash for device_id={result.device_id} "
        f"(plaintext token not written to registry)",
        secrets=secrets,
    )

    if args.agent_out is not None:
        try:
            out = write_agent_config(
                args.agent_out,
                device_id=result.device_id,
                device_token=result.device_token,
                tls_ca_file=args.tls_ca_file,
                consent_file=args.consent_file,
                server_url=args.server_url,
            )
        except Exception as exc:
            # Do not print token; compensate so device is not left active.
            diag(
                f"[provision] agent config failed; revoking new device_id={result.device_id}",
                secrets=secrets,
            )
            try:
                rollback_new_device(args.devices_file, result.device_id)
            except ProvisionError as rollback_exc:
                raise ProvisionError(
                    f"agent config failed ({exc}); compensating revoke also failed "
                    f"({rollback_exc})"
                ) from rollback_exc
            raise ProvisionError(
                f"agent config failed; new device revoked so it is not active: {exc}"
            ) from exc
        diag(
            f"[provision] wrote agent config to {out} "
            "(protect this file; transfer securely to the client)",
            secrets=secrets,
        )

    if args.show_token:
        print_secrets_once(device_id=result.device_id, device_token=result.device_token)
    else:
        diag(
            "[provision] token not printed (--no-show-token); retrieve only from agent-out",
            secrets=secrets,
        )
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    rec = revoke_device(args.devices_file, args.device_id)
    diag(
        f"[provision] revoked device_id={rec.device_id} status={rec.status} "
        f"in {args.devices_file}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
