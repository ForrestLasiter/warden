"""Open the dashboard in its own app window.

Chromium-based browsers (Microsoft Edge, which every Windows 10/11 machine has,
Google Chrome, Chromium, Brave) can show a page as a standalone *app window*:
``--app=<url>`` gives a plain window with the page's title and icon, no address
bar or tabs, and its own taskbar / dock entry. That is what makes the
dashboard feel like a program rather than a web page.

Only well-known install locations are used (on Linux, the browser's command on
PATH), the browser is started without a shell, and the only argument built from
data is the dashboard's own loopback URL. If no such browser is found the
caller falls back to the default browser.
"""

from __future__ import annotations

import os
import shutil

# Launches a browser by absolute path, without a shell.
import subprocess  # nosec B404
import sys
from pathlib import Path

# Size of a new app window, in CSS pixels (the browser remembers the user's
# own resizing after that).
WINDOW_SIZE = "1200,860"


def _windows_candidates() -> list[Path]:
    roots = [os.environ.get(v) for v in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
    rels = [("Microsoft", "Edge", "Application", "msedge.exe"),     # Edge first: always present
            ("Google", "Chrome", "Application", "chrome.exe"),
            ("Chromium", "Application", "chrome.exe"),
            ("BraveSoftware", "Brave-Browser", "Application", "brave.exe")]
    return [Path(root, *rel) for rel in rels for root in roots if root]


def _macos_candidates() -> list[Path]:
    apps = [("Microsoft Edge", "Microsoft Edge"), ("Google Chrome", "Google Chrome"),
            ("Chromium", "Chromium"), ("Brave Browser", "Brave Browser")]
    out: list[Path] = []
    for base in (Path("/Applications"), Path.home() / "Applications"):
        out += [base / f"{app}.app" / "Contents" / "MacOS" / binary for app, binary in apps]
    return out


_LINUX_COMMANDS = ("microsoft-edge", "microsoft-edge-stable", "google-chrome", "google-chrome-stable",
                   "chromium", "chromium-browser", "brave-browser")


def find_app_browser() -> Path | None:
    """The first installed browser that supports app windows, or None."""
    if sys.platform == "win32":
        candidates = _windows_candidates()
    elif sys.platform == "darwin":
        candidates = _macos_candidates()
    else:
        candidates = [Path(p) for p in (shutil.which(c) for c in _LINUX_COMMANDS) if p]
    for path in candidates:
        try:
            if path.is_file():
                return path
        except OSError:
            continue
    return None


def app_window_args(browser: Path, url: str) -> list[str]:
    return [str(browser), f"--app={url}", f"--window-size={WINDOW_SIZE}"]


def open_app_window(url: str) -> bool:
    """Open ``url`` in an app window. True if a browser was started."""
    if not url.startswith(("http://127.0.0.1:", "http://localhost:", "http://[::1]:")):
        return False   # only ever our own loopback dashboard
    browser = find_app_browser()
    if browser is None:
        return False
    kwargs: dict = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
                    "stderr": subprocess.DEVNULL, "close_fds": True}
    if sys.platform != "win32":
        kwargs["start_new_session"] = True     # not killed with our terminal
    try:
        subprocess.Popen(app_window_args(browser, url), **kwargs)  # nosec B603
    except OSError:
        return False
    return True
