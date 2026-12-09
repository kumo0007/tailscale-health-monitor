# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the THM Windows console agent.

Build (from repo root, venv active):
  python -m PyInstaller --noconfirm --clean packaging/thm-agent.spec

Rules:
  - console=True (visible consent UI)
  - do NOT bundle agent.secrets.json, tokens, private keys, or CA private key
  - do NOT bundle certs/, data/, server.config.json, or production configs
  - public CA (ca.pem) remains an external client file
"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

SPECDIR = Path(SPEC).resolve().parent
ROOT = SPECDIR.parent
ENTRY = str(SPECDIR / "agent_entry.py")

# Agent needs schema/redaction/constants only — not Argon2 auth_crypto.
hiddenimports = sorted(
    set(collect_submodules("agent"))
    | {
        "shared",
        "shared.constants",
        "shared.redact",
        "shared.schema",
    }
)

excludes = [
    "aiohttp",
    "argon2",
    "argon2_cffi",
    "pytest",
    "pytest_asyncio",
    "server",
    "provision",
    "tests",
    "tkinter",
    "unittest",
    "shared.auth_crypto",
]

a = Analysis(
    [ENTRY],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=None,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=None)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="thm-agent",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
