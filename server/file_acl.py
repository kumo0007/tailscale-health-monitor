"""Audit path ACL hardening (stdlib / OS tools only).

Failure policy
--------------
Hardening is fail-closed and observable: helpers raise ``AclHardeningError``
on failure. Callers must not treat an audit path as protected unless hardening
returned successfully. ``AuditLogger.log`` returns ``False`` when hardening
fails (and records ``last_acl_error``); it never silently claims success.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Callable, Sequence


class AclHardeningError(RuntimeError):
    """ACL hardening or post-condition verification failed."""


# Injectable for unit tests (mocked failures / missing icacls).
IcaclsRunner = Callable[..., subprocess.CompletedProcess[str]]


def _default_icacls_runner(
    args: Sequence[str], *, timeout: float
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args),
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def operator_principal() -> str:
    user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    if not user:
        raise AclHardeningError("cannot determine operator account (USERNAME/USER unset)")
    domain = os.environ.get("USERDOMAIN") or ""
    if domain and "\\" not in user:
        return f"{domain}\\{user}"
    return user


def harden_audit_path(
    path: Path,
    *,
    is_dir: bool = False,
    icacls_runner: IcaclsRunner | None = None,
    timeout: float = 15.0,
) -> None:
    """Restrict *path* to the operator (Modify) plus SYSTEM/Administrators (Full).

    Raises ``AclHardeningError`` on any failure. Does not return a soft bool.
    """
    target = Path(path)
    if is_dir:
        if not target.is_dir():
            raise AclHardeningError(f"audit directory missing: {target}")
    elif not target.is_file():
        raise AclHardeningError(f"audit file missing: {target}")

    if os.name == "nt":
        _harden_windows_ntfs(
            target,
            is_dir=is_dir,
            icacls_runner=icacls_runner or _default_icacls_runner,
            timeout=timeout,
        )
        return

    try:
        if is_dir:
            os.chmod(target, 0o700)
        else:
            os.chmod(target, 0o600)
    except OSError as exc:
        raise AclHardeningError(f"chmod failed for {target}: {exc}") from exc


def harden_owner_only(
    path: Path,
    *,
    icacls_runner: IcaclsRunner | None = None,
    timeout: float = 15.0,
) -> None:
    """Backward-compatible name: harden a file path (raises on failure)."""
    harden_audit_path(
        path, is_dir=False, icacls_runner=icacls_runner, timeout=timeout
    )


def _run_icacls(
    runner: IcaclsRunner,
    args: Sequence[str],
    *,
    timeout: float,
    action: str,
) -> str:
    try:
        completed = runner(args, timeout=timeout)
    except FileNotFoundError as exc:
        raise AclHardeningError("icacls executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise AclHardeningError(f"icacls timed out during {action}") from exc
    except OSError as exc:
        raise AclHardeningError(f"icacls could not be executed during {action}: {exc}") from exc

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise AclHardeningError(
            f"icacls {action} failed (exit {completed.returncode}): {detail}"
        )
    return completed.stdout or ""


def _harden_windows_ntfs(
    path: Path,
    *,
    is_dir: bool,
    icacls_runner: IcaclsRunner,
    timeout: float,
) -> None:
    principal = operator_principal()
    # Directory: propagate to children via (OI)(CI). File: object-only ACE.
    op_rights = "(OI)(CI)(M)" if is_dir else "(M)"
    sys_rights = "(OI)(CI)(F)" if is_dir else "(F)"
    adm_rights = "(OI)(CI)(F)" if is_dir else "(F)"

    apply_cmd = [
        "icacls",
        str(path),
        "/inheritance:r",
        "/grant:r",
        f"{principal}:{op_rights}",
        "/grant:r",
        rf"NT AUTHORITY\SYSTEM:{sys_rights}",
        "/grant:r",
        rf"BUILTIN\Administrators:{adm_rights}",
    ]
    # Drop broad groups if they exist as explicit ACEs after inheritance removal.
    for broad in ("Everyone", "Users", r"BUILTIN\Users", r"NT AUTHORITY\Authenticated Users"):
        apply_cmd.extend(["/remove:g", broad])

    _run_icacls(icacls_runner, apply_cmd, timeout=timeout, action="apply")
    listing = _run_icacls(
        icacls_runner, ["icacls", str(path)], timeout=timeout, action="verify"
    )
    _verify_windows_acl_listing(listing, principal=principal, path=path)


def _ace_lines(listing: str, path: Path) -> list[str]:
    """Extract ACE text lines from icacls output (exclude the path prefix)."""
    path_l = str(path).replace("/", "\\").lower().rstrip("\\")
    aces: list[str] = []
    for raw in listing.splitlines():
        line = raw.strip()
        if not line or line.lower().startswith("successfully processed"):
            continue
        lower = line.replace("/", "\\").lower()
        if lower.startswith(path_l):
            # "C:\\path\\file USER:(M)" — keep only the ACE portion when present.
            remainder = line[len(str(path)) :].lstrip(" \\")
            # If path casing/prefix differs, split on first run of spaces after path.
            if ":" in line:
                # Prefer portion after path: take everything after the path string.
                idx = lower.find(path_l)
                if idx == 0:
                    remainder = line[len(path_l) :].lstrip(" \\")
            if remainder and ":" in remainder:
                aces.append(remainder)
            continue
        aces.append(line)
    return aces


def _verify_windows_acl_listing(listing: str, *, principal: str, path: Path) -> None:
    """Fail closed if inheritance or broad grants remain, or operator lacks access."""
    aces = _ace_lines(listing, path)
    if not aces:
        raise AclHardeningError(f"no ACL entries returned for {path}")

    joined = "\n".join(aces)
    lower = joined.lower()

    for ace in aces:
        if re.search(r"\(I\)", ace, flags=re.IGNORECASE):
            raise AclHardeningError(f"inherited ACE still present on {path}: {ace}")

    forbidden = (
        (r"(?i)\beveryone\b", "Everyone"),
        (r"(?i)\bbuiltin\\users\b", r"BUILTIN\Users"),
        (r"(?i)(?<!\\)\busers\b", "Users"),
        (r"(?i)\bauthenticated users\b", "Authenticated Users"),
    )
    for pat, label in forbidden:
        if re.search(pat, joined):
            raise AclHardeningError(f"broad principal still present on {path}: {label}")

    principal_l = principal.lower().replace("/", "\\")
    leaf = principal_l.split("\\")[-1]
    if principal_l not in lower and leaf not in lower:
        raise AclHardeningError(f"operator principal missing from ACL on {path}")

    if not re.search(
        re.escape(leaf) + r"[^\n]*\([^)]*(?:M|F)[^)]*\)",
        joined,
        flags=re.IGNORECASE,
    ):
        raise AclHardeningError(f"operator lacks Modify/Full on {path}")

    if not re.search(r"(?i)\bsystem\b", joined):
        raise AclHardeningError(f"SYSTEM missing from ACL on {path}")
    if not re.search(r"(?i)\badministrators\b", joined):
        raise AclHardeningError(f"Administrators missing from ACL on {path}")
