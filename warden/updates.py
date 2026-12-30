"""Check GitHub for a newer Warden release - only when the user asks.

Warden never checks on its own. The check is one HTTPS request to GitHub's
public releases API; nothing about this computer is sent beyond what any web
request carries (IP address, the ``warden-scanner`` user agent). Offline mode
refuses it.
"""

from __future__ import annotations

import re
from typing import Any

from . import __version__, net

REPO = "ForrestLasiter/warden"
API = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES = f"https://github.com/{REPO}/releases/latest"


def _parts(version: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", version.split("-")[0].split("+")[0])
    return tuple(int(n) for n in nums[:3]) or (0,)


def is_newer(latest: str, current: str = __version__) -> bool:
    return _parts(latest) > _parts(current)


def check(config: Any = None) -> dict[str, Any]:
    """{current, latest, newer, url}. Raises net.OfflineError / net.NetworkError."""
    try:
        resp = net.get(API, config=config, headers={"accept": "application/vnd.github+json"})
    except net.OfflineError:
        raise
    except Exception as exc:  # noqa: BLE001 - any transport failure
        raise net.NetworkError(f"could not reach GitHub ({type(exc).__name__})") from None
    if resp.status_code != 200:
        raise net.NetworkError(f"GitHub answered HTTP {resp.status_code}")
    try:
        data = resp.json()
        tag = str(data["tag_name"])
    except (ValueError, KeyError, TypeError):
        raise net.NetworkError("unexpected answer from GitHub") from None
    latest = tag.lstrip("v")
    url = str(data.get("html_url") or RELEASES)
    if not url.startswith(f"https://github.com/{REPO}/"):
        url = RELEASES
    return {"current": __version__, "latest": latest, "newer": is_newer(latest), "url": url}
