"""Where a person's files actually are, and browsing folders for the dashboard.

Desktop, Documents and Downloads are often not under the home folder (OneDrive,
a redirected profile, another drive), so on Windows they come from the shell's
Known Folders API and on Linux from the XDG user-dirs file, with the
conventional ``~/Desktop``-style paths only as a fallback.
"""

from __future__ import annotations

import os
import re
import string
import sys
from pathlib import Path
from typing import Any

MAX_ENTRIES = 1000

# FOLDERID_* GUIDs (KnownFolders.h).
_WIN_FOLDERS = {
    "Desktop": "B4BFCC3A-DB2C-424C-B029-7FE99A87C641",
    "Documents": "FDD39AD0-238F-46AF-ADB4-6C85480369C7",
    "Downloads": "374DE290-123F-4565-9164-39C4925E467B",
}
_XDG_KEYS = {"Desktop": "XDG_DESKTOP_DIR", "Documents": "XDG_DOCUMENTS_DIR", "Downloads": "XDG_DOWNLOAD_DIR"}


def _win_known_folder(guid: str) -> Path | None:
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    parts = guid.split("-")
    tail = bytes.fromhex(parts[3] + parts[4])
    g = GUID(int(parts[0], 16), int(parts[1], 16), int(parts[2], 16),
             (ctypes.c_ubyte * 8).from_buffer_copy(tail))
    out = ctypes.c_wchar_p()
    try:
        shell32 = ctypes.windll.shell32
        if shell32.SHGetKnownFolderPath(ctypes.byref(g), 0, None, ctypes.byref(out)) != 0:
            return None
        return Path(out.value) if out.value else None
    except (OSError, AttributeError):
        return None
    finally:
        if out:
            ctypes.windll.ole32.CoTaskMemFree(out)


def _xdg_dir(key: str, home: Path) -> Path | None:
    cfg = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "user-dirs.dirs"
    try:
        text = cfg.read_text(encoding="utf-8")
    except OSError:
        return None
    m = re.search(rf'^{key}="([^"]+)"', text, re.M)
    if not m:
        return None
    return Path(m.group(1).replace("$HOME", str(home)))


def user_places() -> list[dict[str, str]]:
    """Home, Desktop, Documents and Downloads that exist on this computer."""
    home = Path.home()
    places = [("Home", home)]
    for name in ("Desktop", "Documents", "Downloads"):
        found = _win_known_folder(_WIN_FOLDERS[name]) if sys.platform == "win32" else _xdg_dir(_XDG_KEYS[name], home)
        places.append((name, found or home / name))
    out, seen = [], set()
    for name, path in places:
        try:
            if path.is_dir() and str(path) not in seen:
                seen.add(str(path))
                out.append({"name": name, "path": str(path)})
        except OSError:
            continue
    return out


def roots() -> list[dict[str, str]]:
    """Drives on Windows; the filesystem root elsewhere."""
    if sys.platform == "win32":
        drives = []
        for letter in string.ascii_uppercase:
            d = f"{letter}:\\"
            try:
                if os.path.isdir(d):
                    drives.append({"name": f"{letter}:", "path": d})
            except OSError:
                continue
        return drives
    return [{"name": "/", "path": "/"}]


class BrowseError(ValueError):
    pass


def list_folder(path: str | None, *, include_files: bool = True) -> dict[str, Any]:
    """The folders (and optionally files) inside ``path``; with no path, the
    drives / root. Names only - nothing is opened or read."""
    if not path:
        return {"path": None, "parent": None, "entries": [
            {"name": r["name"], "path": r["path"], "dir": True} for r in roots()], "truncated": False}
    if not isinstance(path, str) or len(path) > 4096 or "\x00" in path:
        raise BrowseError("not a folder")
    folder = Path(path)
    if not folder.is_absolute():
        raise BrowseError("not a folder")
    try:
        if not folder.is_dir():
            raise BrowseError("not a folder")
        items = list(os.scandir(folder))
    except BrowseError:
        raise
    except OSError as exc:
        raise BrowseError(f"cannot open this folder ({exc.strerror or 'access denied'})") from None
    entries: list[dict[str, Any]] = []
    for item in items:
        try:
            is_dir = item.is_dir()
        except OSError:
            continue
        if not is_dir and not include_files:
            continue
        entries.append({"name": item.name, "path": item.path, "dir": is_dir})
    entries.sort(key=lambda e: (not e["dir"], str(e["name"]).casefold()))
    parent = folder.parent
    return {"path": str(folder), "parent": str(parent) if parent != folder else None,
            "entries": entries[:MAX_ENTRIES], "truncated": len(entries) > MAX_ENTRIES}
