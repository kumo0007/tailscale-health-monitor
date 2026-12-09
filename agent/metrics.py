"""Read-only allowlisted metrics (no process lists or personal data)."""

from __future__ import annotations

import platform
import shutil
import socket
import time
from typing import Any, Callable

# Public allowlist — keep in sync with shared schema / docs/REPORT_SCHEMA.md
METRIC_ALLOWLIST = frozenset(
    {
        "os.name",
        "os.version",
        "os.build",
        "os.arch",
        "hostname",
        "uptime_seconds",
        "cpu.percent",
        "memory.total_bytes",
        "memory.used_bytes",
        "disks.mount",
        "disks.total_bytes",
        "disks.used_bytes",
    }
)

METRIC_EXCLUSIONS = frozenset(
    {
        "processes",
        "process_list",
        "running_applications",
        "command_lines",
        "files",
        "credentials",
        "browser",
        "clipboard",
        "keystrokes",
        "screenshots",
    }
)


class MetricsError(RuntimeError):
    """Failed to collect an allowlisted metric."""


def collect_metrics(
    *,
    cpu_sampler: Callable[[], float] | None = None,
    memory_sampler: Callable[[], tuple[int, int]] | None = None,
    disk_sampler: Callable[[], list[dict[str, Any]]] | None = None,
    uptime_sampler: Callable[[], int] | None = None,
    hostname_sampler: Callable[[], str] | None = None,
    os_sampler: Callable[[], dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Collect only allowlisted fields. Never gathers process information."""
    os_info = (os_sampler or _collect_os)()
    hostname = (hostname_sampler or _collect_hostname)()
    uptime = (uptime_sampler or _collect_uptime_seconds)()
    cpu_percent = (cpu_sampler or _collect_cpu_percent)()
    total_bytes, used_bytes = (memory_sampler or _collect_memory)()
    disks = (disk_sampler or _collect_disks)()

    # Clamp / normalize for schema.
    if cpu_percent < 0:
        cpu_percent = 0.0
    if cpu_percent > 100:
        cpu_percent = 100.0
    if used_bytes > total_bytes:
        used_bytes = total_bytes

    return {
        "hostname": hostname[:255] or "unknown",
        "os": {
            "name": _clip(os_info.get("name", "Windows"), 128),
            "version": _clip(os_info.get("version", "unknown"), 128),
            "build": _clip(os_info.get("build", "unknown"), 128),
            "arch": _clip(os_info.get("arch", platform.machine() or "unknown"), 128),
        },
        "uptime_seconds": max(0, int(uptime)),
        "cpu": {"percent": float(cpu_percent)},
        "memory": {"total_bytes": int(total_bytes), "used_bytes": int(used_bytes)},
        "disks": disks,
    }


def assert_no_forbidden_fields(payload: dict[str, Any]) -> None:
    """Raise if excluded categories appear anywhere in the report object."""
    blob = _flatten_keys(payload)
    for key in blob:
        lowered = key.lower()
        for banned in METRIC_EXCLUSIONS:
            if banned in lowered:
                raise MetricsError(f"forbidden metric field present: {key}")


def _clip(value: str, max_len: int) -> str:
    text = (value or "unknown").replace("\x00", "")
    return text[:max_len] if text else "unknown"


def _flatten_keys(obj: Any, prefix: str = "") -> list[str]:
    out: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            out.append(path)
            out.extend(_flatten_keys(value, path))
    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            path = f"{prefix}[{idx}]"
            out.extend(_flatten_keys(value, path))
    return out


def _collect_hostname() -> str:
    try:
        return socket.gethostname() or "unknown"
    except OSError:
        return "unknown"


def _collect_os() -> dict[str, str]:
    name = platform.system() or "Windows"
    version = platform.version() or "unknown"
    release = platform.release() or "unknown"
    build = release
    # Windows: platform.version() often includes build; prefer win32_ver when present.
    try:
        win = platform.win32_ver()
        if win and win[0]:
            release = win[0] or release
            build = win[1] or build
            version = release
    except (AttributeError, OSError):
        pass
    arch = platform.machine() or "unknown"
    return {"name": name, "version": version, "build": build, "arch": arch}


def _collect_uptime_seconds() -> int:
    if platform.system() == "Windows":
        try:
            import ctypes

            millis = int(ctypes.windll.kernel32.GetTickCount64())  # type: ignore[attr-defined]
            return max(0, millis // 1000)
        except (AttributeError, OSError, ValueError):
            pass
    # Non-Windows / fallback: monotonic since process start is not boot time;
    # use 0 rather than inventing process-list based estimates.
    try:
        with open("/proc/uptime", encoding="utf-8") as fh:
            return max(0, int(float(fh.read().split()[0])))
    except OSError:
        return 0


def _collect_memory() -> tuple[int, int]:
    if platform.system() == "Windows":
        try:
            import ctypes
            from ctypes import wintypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", wintypes.DWORD),
                    ("dwMemoryLoad", wintypes.DWORD),
                    ("ullTotalPhys", ctypes.c_uint64),
                    ("ullAvailPhys", ctypes.c_uint64),
                    ("ullTotalPageFile", ctypes.c_uint64),
                    ("ullAvailPageFile", ctypes.c_uint64),
                    ("ullTotalVirtual", ctypes.c_uint64),
                    ("ullAvailVirtual", ctypes.c_uint64),
                    ("ullAvailExtendedVirtual", ctypes.c_uint64),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
                raise OSError("GlobalMemoryStatusEx failed")
            total = int(stat.ullTotalPhys)
            used = total - int(stat.ullAvailPhys)
            return total, max(0, used)
        except (AttributeError, OSError, ValueError) as exc:
            raise MetricsError(f"memory collection failed: {exc}") from exc
    # Linux fallback for unit tests on non-Windows CI if ever used.
    try:
        meminfo: dict[str, int] = {}
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2:
                    meminfo[parts[0].rstrip(":")] = int(parts[1]) * 1024
        total = meminfo.get("MemTotal", 0)
        available = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
        used = max(0, total - available)
        return total, used
    except OSError as exc:
        raise MetricsError(f"memory collection failed: {exc}") from exc


def _collect_cpu_percent() -> float:
    """Sample CPU via two GetSystemTimes /proc reads ~100ms apart."""
    if platform.system() == "Windows":
        try:
            idle1, kernel1, user1 = _windows_times()
            time.sleep(0.1)
            idle2, kernel2, user2 = _windows_times()
            idle = idle2 - idle1
            kernel = kernel2 - kernel1
            user = user2 - user1
            total = kernel + user
            if total <= 0:
                return 0.0
            busy = total - idle
            return max(0.0, min(100.0, (busy / total) * 100.0))
        except (AttributeError, OSError, ValueError):
            return 0.0
    return _linux_cpu_percent()


def _linux_cpu_percent() -> float:
    try:
        def read_proc() -> tuple[int, int]:
            with open("/proc/stat", encoding="utf-8") as fh:
                parts = fh.readline().split()
            values = [int(x) for x in parts[1:]]
            total = sum(values)
            idle = values[3] + (values[4] if len(values) > 4 else 0)
            return total, idle

        t1, i1 = read_proc()
        time.sleep(0.1)
        t2, i2 = read_proc()
        total = t2 - t1
        idle = i2 - i1
        if total <= 0:
            return 0.0
        return max(0.0, min(100.0, (1.0 - (idle / total)) * 100.0))
    except OSError:
        return 0.0


def _windows_times() -> tuple[int, int, int]:
    import ctypes
    from ctypes import wintypes

    class FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    idle = FILETIME()
    kernel = FILETIME()
    user = FILETIME()
    ok = ctypes.windll.kernel32.GetSystemTimes(  # type: ignore[attr-defined]
        ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
    )
    if not ok:
        raise OSError("GetSystemTimes failed")

    def to_int(ft: FILETIME) -> int:
        return (int(ft.dwHighDateTime) << 32) + int(ft.dwLowDateTime)

    return to_int(idle), to_int(kernel), to_int(user)


def _collect_disks() -> list[dict[str, Any]]:
    from shared.constants import MAX_DISKS, MAX_MOUNT_LEN

    mounts: list[str] = []
    if platform.system() == "Windows":
        try:
            import ctypes

            bitmask = ctypes.windll.kernel32.GetLogicalDrives()  # type: ignore[attr-defined]
            for i in range(26):
                if bitmask & (1 << i):
                    mounts.append(f"{chr(ord('A') + i)}:\\")
        except (AttributeError, OSError):
            mounts = ["C:\\"]
    else:
        mounts = ["/"]

    disks: list[dict[str, Any]] = []
    for mount in mounts:
        if len(disks) >= MAX_DISKS:
            break
        try:
            usage = shutil.disk_usage(mount)
        except OSError:
            continue
        disks.append(
            {
                "mount": mount[:MAX_MOUNT_LEN],
                "total_bytes": int(usage.total),
                "used_bytes": int(usage.used),
            }
        )
    return disks
