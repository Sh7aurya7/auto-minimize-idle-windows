#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""auto_minimize_idle.pyw

Automatically minimizes top-level application windows that have not been
focused for a configurable number of minutes.

Highlights
----------
* Standard library only (ctypes / ctypes.wintypes / json / logging / pathlib).
* 64-bit safe Win32 bindings (explicit argtypes/restype everywhere).
* Auto-generated, hot-reloadable ``config.json`` next to the script.
* Non-blocking minimize via ShowWindowAsync (never waits on a hung window).
* Single instance protection through a named Windows mutex.
* Capped rotating log file next to the script (no console window under .pyw).

Run it silently by double-clicking the .pyw file (or with pythonw.exe).
Run it in a terminal with ``python auto_minimize_idle.pyw`` for live output.
"""

from __future__ import annotations

import ctypes
import json
import logging
import logging.handlers
import os
import sys
import time
from ctypes import wintypes
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

APP_DIR = Path(__file__).resolve().parent
CONFIG_PATH = APP_DIR / "config.json"
LOG_PATH = APP_DIR / "auto_minimize.log"

# ---------------------------------------------------------------------------
# Win32 constants
# ---------------------------------------------------------------------------

GA_ROOTOWNER = 3
GWL_EXSTYLE = -20
GW_OWNER = 4

WS_EX_TOOLWINDOW = 0x00000080
WS_EX_TOPMOST = 0x00000008
WS_EX_APPWINDOW = 0x00040000

SW_MINIMIZE = 6

DWMWA_CLOAKED = 14

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ERROR_ALREADY_EXISTS = 183

MUTEX_NAME = "Global\\AutoMinimizeIdleWindowsMutex"
# Creating a "Global\" kernel object needs SeCreateGlobalPrivilege, which
# ordinary (non-elevated) desktop sessions may not hold. When that fails we
# fall back to the per-session "Local\" namespace, which is still a correct
# single-instance guard for an interactive logon.
MUTEX_NAME_FALLBACK = "Local\\AutoMinimizeIdleWindowsMutex"

MAX_PATH_LONG = 32768  # QueryFullProcessImageNameW supports long paths

# ---------------------------------------------------------------------------
# Logging (file only: .pyw has no console, and a None sys.stderr is unsafe)
# ---------------------------------------------------------------------------

LOGGER = logging.getLogger("auto_minimize")
LOG_FORMAT = "%(asctime)s %(levelname)-8s %(message)s"
LOG_MAX_BYTES = 512 * 1024
LOG_BACKUP_COUNT = 2

# Repeat-suppression for unexpected per-cycle errors (prevents log flooding).
ERROR_LOG_THROTTLE_SECONDS = 300.0
_last_error_signature: str | None = None
_last_error_time = 0.0


def setup_logging() -> None:
    """Configure a capped rotating log file next to the script."""
    LOGGER.setLevel(logging.INFO)
    LOGGER.propagate = False
    if LOGGER.handlers:
        return
    try:
        handler = logging.handlers.RotatingFileHandler(
            LOG_PATH,
            maxBytes=LOG_MAX_BYTES,
            backupCount=LOG_BACKUP_COUNT,
            encoding="utf-8",
            delay=True,
        )
    except OSError:
        # Read-only folder: stay silent rather than crash under pythonw.
        LOGGER.addHandler(logging.NullHandler())
        return
    handler.setFormatter(logging.Formatter(LOG_FORMAT))
    LOGGER.addHandler(handler)


def log_exception_throttled(exc: BaseException) -> None:
    """Log an unexpected loop error, but not the same one over and over."""
    global _last_error_signature, _last_error_time
    signature = f"{type(exc).__name__}: {exc}"
    now = time.monotonic()
    if (
        signature != _last_error_signature
        or now - _last_error_time >= ERROR_LOG_THROTTLE_SECONDS
    ):
        LOGGER.exception("Unexpected error in the check loop: %s", signature)
        _last_error_signature = signature
        _last_error_time = now


# ---------------------------------------------------------------------------
# Win32 bindings (use_last_error so GetLastError() is reliable per call)
# ---------------------------------------------------------------------------

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
dwmapi = ctypes.WinDLL("dwmapi", use_last_error=True)

WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

# --- user32 -----------------------------------------------------------------
user32.GetForegroundWindow.argtypes = []
user32.GetForegroundWindow.restype = wintypes.HWND

user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
user32.GetAncestor.restype = wintypes.HWND

user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
user32.EnumWindows.restype = wintypes.BOOL

user32.IsWindow.argtypes = [wintypes.HWND]
user32.IsWindow.restype = wintypes.BOOL

user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.IsWindowVisible.restype = wintypes.BOOL

user32.IsIconic.argtypes = [wintypes.HWND]
user32.IsIconic.restype = wintypes.BOOL

user32.IsZoomed.argtypes = [wintypes.HWND]
user32.IsZoomed.restype = wintypes.BOOL

user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
user32.GetWindowTextLengthW.restype = ctypes.c_int

user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetWindowTextW.restype = ctypes.c_int

# GetWindowLongPtrW only exists on 64-bit user32; 32-bit Python needs the
# plain GetWindowLongW with an explicitly signed return type.
if hasattr(user32, "GetWindowLongPtrW"):
    _get_window_long = user32.GetWindowLongPtrW
    _get_window_long.argtypes = [wintypes.HWND, ctypes.c_int]
    _get_window_long.restype = ctypes.c_ssize_t
else:  # pragma: no cover - only on 32-bit interpreters
    _get_window_long = user32.GetWindowLongW
    _get_window_long.argtypes = [wintypes.HWND, ctypes.c_int]
    _get_window_long.restype = ctypes.c_long

user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
user32.GetWindow.restype = wintypes.HWND

user32.GetWindowThreadProcessId.argtypes = [
    wintypes.HWND,
    ctypes.POINTER(wintypes.DWORD),
]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD

user32.ShowWindowAsync.argtypes = [wintypes.HWND, ctypes.c_int]
user32.ShowWindowAsync.restype = wintypes.BOOL

# --- kernel32 ---------------------------------------------------------------
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE

kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.CreateMutexW.restype = wintypes.HANDLE

# --- dwmapi -----------------------------------------------------------------
dwmapi.DwmGetWindowAttribute.argtypes = [
    wintypes.HWND,
    wintypes.DWORD,
    wintypes.LPVOID,
    wintypes.DWORD,
]
dwmapi.DwmGetWindowAttribute.restype = ctypes.c_long  # HRESULT


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DEFAULT_CONFIG: dict = {
    "idle_minutes": 15,
    "check_interval_seconds": 10,
    "ignore_maximized": False,
    "ignore_always_on_top": True,
    "excluded_processes": [
        "explorer.exe",
        "taskmgr.exe",
        "applicationframehost.exe",
    ],
    "excluded_title_keywords": [],
}


def _sanitize_config(raw: object) -> dict:
    """Merge a parsed JSON object with the defaults, validating each field."""
    cfg = {
        "idle_minutes": DEFAULT_CONFIG["idle_minutes"],
        "check_interval_seconds": DEFAULT_CONFIG["check_interval_seconds"],
        "ignore_maximized": DEFAULT_CONFIG["ignore_maximized"],
        "ignore_always_on_top": DEFAULT_CONFIG["ignore_always_on_top"],
        "excluded_processes": list(DEFAULT_CONFIG["excluded_processes"]),
        "excluded_title_keywords": [],
    }
    if not isinstance(raw, dict):
        LOGGER.warning("config.json must contain a JSON object; using defaults.")
        return cfg

    idle = raw.get("idle_minutes", cfg["idle_minutes"])
    try:
        idle_value = float(idle)
        if idle_value <= 0:
            raise ValueError
        cfg["idle_minutes"] = idle_value
    except (TypeError, ValueError):
        LOGGER.warning(
            "idle_minutes=%r is invalid (must be a number > 0); using %s.",
            idle,
            cfg["idle_minutes"],
        )

    interval = raw.get("check_interval_seconds", cfg["check_interval_seconds"])
    try:
        interval_value = float(interval)
        if interval_value < 1:
            raise ValueError
        cfg["check_interval_seconds"] = interval_value
    except (TypeError, ValueError):
        LOGGER.warning(
            "check_interval_seconds=%r is invalid (must be a number >= 1); "
            "using %s.",
            interval,
            cfg["check_interval_seconds"],
        )

    for key in ("ignore_maximized", "ignore_always_on_top"):
        value = raw.get(key, cfg[key])
        if isinstance(value, bool):
            cfg[key] = value
        else:
            LOGGER.warning("%s=%r is not a boolean; using %s.", key, value, cfg[key])

    for key in ("excluded_processes", "excluded_title_keywords"):
        value = raw.get(key, cfg[key])
        if isinstance(value, list):
            cfg[key] = [item.strip() for item in value if isinstance(item, str) and item.strip()]
        else:
            LOGGER.warning("%s=%r is not a list; using %s.", key, value, cfg[key])

    return cfg


class ConfigWatcher:
    """Owns config.json: creates it on first run and reloads it when it changes."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._mtime_ns: int | None = None
        self._config: dict = _sanitize_config({})

    # -- helpers ------------------------------------------------------------
    def _write_defaults(self) -> None:
        tmp_path = self._path.with_suffix(".json.tmp")
        try:
            tmp_path.write_text(
                json.dumps(DEFAULT_CONFIG, indent=2) + "\n", encoding="utf-8"
            )
            os.replace(tmp_path, self._path)
            LOGGER.info("Created default configuration at %s", self._path)
        except OSError as exc:
            LOGGER.error("Could not create %s: %s", self._path, exc)
            try:
                tmp_path.unlink()
            except OSError:
                pass

    def _read(self) -> dict:
        try:
            stat = self._path.stat()
            text = self._path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return self._config
        except OSError as exc:
            LOGGER.warning("Could not read %s: %s", self._path, exc)
            return self._config

        self._mtime_ns = stat.st_mtime_ns
        try:
            raw = json.loads(text)
        except ValueError as exc:
            LOGGER.warning(
                "Invalid JSON in %s (%s); keeping the previous configuration.",
                self._path,
                exc,
            )
            return self._config
        return _sanitize_config(raw)

    # -- public API ---------------------------------------------------------
    def load_initial(self) -> dict:
        if not self._path.exists():
            self._write_defaults()
        self._config = self._read()
        return self._config

    def reload_if_changed(self) -> dict:
        try:
            mtime_ns = self._path.stat().st_mtime_ns
        except OSError:
            return self._config  # deleted/renamed: keep what we have
        if mtime_ns == self._mtime_ns:
            return self._config
        previous = self._config
        self._config = self._read()
        if self._config != previous:
            LOGGER.info(
                "Reloaded %s (idle=%.2f min, interval=%.1fs, ignore_maximized=%s, "
                "ignore_topmost=%s, excluded_procs=%d, excluded_keywords=%d).",
                self._path.name,
                self._config["idle_minutes"],
                self._config["check_interval_seconds"],
                self._config["ignore_maximized"],
                self._config["ignore_always_on_top"],
                len(self._config["excluded_processes"]),
                len(self._config["excluded_title_keywords"]),
            )
        return self._config


# ---------------------------------------------------------------------------
# Window / process helpers
# ---------------------------------------------------------------------------


def get_window_title(hwnd: int) -> str:
    length = user32.GetWindowTextLengthW(hwnd)
    if length <= 0:
        return ""
    buffer = ctypes.create_unicode_buffer(length + 1)
    user32.GetWindowTextW(hwnd, buffer, length + 1)
    return buffer.value


def get_process_name(hwnd: int) -> str:
    """Return the lower-case executable name for a window, or "" on failure."""
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    if not pid.value:
        return ""

    handle = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value
    )
    if not handle:
        return ""
    try:
        size = wintypes.DWORD(MAX_PATH_LONG)
        buffer = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(
            handle, 0, buffer, ctypes.byref(size)
        ):
            return os.path.basename(buffer.value).lower()
        return ""
    finally:
        kernel32.CloseHandle(handle)


def is_cloaked(hwnd: int) -> bool:
    """True for cloaked windows (suspended/hidden UWP apps, other desktops)."""
    cloaked = wintypes.DWORD(0)
    result = dwmapi.DwmGetWindowAttribute(
        hwnd, DWMWA_CLOAKED, ctypes.byref(cloaked), ctypes.sizeof(cloaked)
    )
    return result == 0 and cloaked.value != 0


def get_ex_style(hwnd: int) -> int:
    return int(_get_window_long(hwnd, GWL_EXSTYLE)) & 0xFFFFFFFF


def is_eligible(
    hwnd: int,
    cfg: dict,
    foreground_hwnd: int,
    foreground_root: int,
) -> bool:
    """Return True only for visible, unminimized, real taskbar windows."""
    if hwnd == foreground_hwnd or hwnd == foreground_root:
        return False
    if not user32.IsWindowVisible(hwnd):
        return False
    if user32.IsIconic(hwnd):
        return False

    title = get_window_title(hwnd)
    if not title:
        return False

    ex_style = get_ex_style(hwnd)
    if ex_style & WS_EX_TOOLWINDOW:
        return False

    # Owned windows without WS_EX_APPWINDOW are dialogs/popups, not taskbar apps.
    if user32.GetWindow(hwnd, GW_OWNER) and not (ex_style & WS_EX_APPWINDOW):
        return False

    if is_cloaked(hwnd):
        return False

    if cfg["ignore_maximized"] and user32.IsZoomed(hwnd):
        return False

    if cfg["ignore_always_on_top"] and (ex_style & WS_EX_TOPMOST):
        return False

    excluded_processes = {name.lower() for name in cfg["excluded_processes"]}
    if excluded_processes:
        process_name = get_process_name(hwnd)
        if process_name and process_name in excluded_processes:
            return False

    lowered_title = title.lower()
    for keyword in cfg["excluded_title_keywords"]:
        if keyword and keyword.lower() in lowered_title:
            return False

    return True


def minimize_window(hwnd: int, title: str) -> bool:
    """Minimize without blocking; never waits on a hung window."""
    if user32.ShowWindowAsync(hwnd, SW_MINIMIZE):
        LOGGER.info('Minimized: "%s" (hwnd=%#x)', title, hwnd)
        return True
    LOGGER.warning(
        'ShowWindowAsync failed for "%s" (hwnd=%#x, error=%d)',
        title,
        hwnd,
        ctypes.get_last_error(),
    )
    return False


def enumerate_top_level_windows() -> list[int]:
    handles: list[int] = []

    def _callback(hwnd, _lparam):  # noqa: ANN001 - ctypes callback signature
        handles.append(hwnd)
        return True

    callback = WNDENUMPROC(_callback)
    try:
        user32.EnumWindows(callback, 0)
    except OSError as exc:  # protection against EnumWindows failure
        LOGGER.warning("EnumWindows failed: %s", exc)
    return handles


# ---------------------------------------------------------------------------
# Core check cycle
# ---------------------------------------------------------------------------


def check_once(cfg: dict, last_focused: dict[int, float]) -> int:
    """Run one scan. Returns the number of windows minimized this cycle."""
    now = time.monotonic()
    idle_seconds = cfg["idle_minutes"] * 60.0

    foreground_hwnd = user32.GetForegroundWindow() or 0
    foreground_root = 0
    if foreground_hwnd:
        foreground_root = user32.GetAncestor(foreground_hwnd, GA_ROOTOWNER) or 0

    for hwnd in (foreground_hwnd, foreground_root):
        if hwnd:
            last_focused[hwnd] = now

    minimized = 0
    for hwnd in enumerate_top_level_windows():
        try:
            if not is_eligible(hwnd, cfg, foreground_hwnd, foreground_root):
                continue

            last_seen = last_focused.get(hwnd)
            if last_seen is None:
                # Newly discovered: start its idle clock now so pre-existing
                # windows are not minimized the moment the script starts.
                last_focused[hwnd] = now
                continue

            if now - last_seen >= idle_seconds:
                minimize_window(hwnd, get_window_title(hwnd))
                # Reset the clock either way: a window that refuses to
                # minimize is retried after another full idle period, not
                # hammered every poll cycle.
                last_focused[hwnd] = now
                minimized += 1
        except Exception:  # one bad window must not abort the whole scan
            LOGGER.exception("Error while processing hwnd=%#x", hwnd)

    # Drop handles for windows that no longer exist.
    for hwnd in [h for h in last_focused if not user32.IsWindow(h)]:
        del last_focused[hwnd]

    return minimized


# ---------------------------------------------------------------------------
# Single instance
# ---------------------------------------------------------------------------


def acquire_single_instance() -> tuple[str, int | None]:
    """Return ("ok"|"already_running"|"unavailable", mutex_handle)."""
    for name in (MUTEX_NAME, MUTEX_NAME_FALLBACK):
        ctypes.set_last_error(0)
        handle = kernel32.CreateMutexW(None, False, name)
        if not handle:
            LOGGER.warning(
                "CreateMutexW(%s) failed (error=%d)", name, ctypes.get_last_error()
            )
            continue
        if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(handle)
            LOGGER.info("Another instance is already running (%s); exiting.", name)
            return "already_running", None
        LOGGER.info("Single-instance mutex acquired: %s", name)
        return "ok", handle
    LOGGER.error("Could not create any single-instance mutex; continuing anyway.")
    return "unavailable", None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> int:
    setup_logging()
    LOGGER.info("Starting auto_minimize_idle (pid=%d, python=%s).", os.getpid(), sys.version.split()[0])

    try:
        cfg_watcher = ConfigWatcher(CONFIG_PATH)
        cfg = cfg_watcher.load_initial()

        status, mutex_handle = acquire_single_instance()
        if status == "already_running":
            logging.shutdown()
            return 0

        LOGGER.info(
            "Watching windows: idle=%.2f min, interval=%.1fs, ignore_maximized=%s, "
            "ignore_topmost=%s.",
            cfg["idle_minutes"],
            cfg["check_interval_seconds"],
            cfg["ignore_maximized"],
            cfg["ignore_always_on_top"],
        )

        last_focused: dict[int, float] = {}

        while True:
            cycle_start = time.monotonic()
            try:
                cfg = cfg_watcher.reload_if_changed()
                check_once(cfg, last_focused)
            except Exception as exc:  # keep the service alive
                log_exception_throttled(exc)

            elapsed = time.monotonic() - cycle_start
            sleep_for = max(0.5, float(cfg["check_interval_seconds"]) - elapsed)
            time.sleep(sleep_for)

    except KeyboardInterrupt:
        LOGGER.info("Interrupted (Ctrl+C); exiting.")
        return 0
    except Exception as exc:
        LOGGER.exception("Fatal error: %s", exc)
        return 1
    finally:
        try:
            if "mutex_handle" in locals() and mutex_handle:
                kernel32.CloseHandle(mutex_handle)
        finally:
            logging.shutdown()


if __name__ == "__main__":
    sys.exit(main())