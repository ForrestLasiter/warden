"""Dashboard API for the Protection, Schedules, Detection rules, Settings and
About pages, plus folder browsing.

Each function takes the parsed JSON body (for POSTs) and returns
``(payload, http_status)``. The HTTP layer in ``server.py`` does the host,
origin and token checks before any of these run. Everything here calls the
same code the CLI uses, so the dashboard can't bypass a check the CLI makes.
"""

from __future__ import annotations

import base64
import re
import threading
import time
from pathlib import Path
from typing import Any

from .. import __version__, audit, net, places, settings, updates
from ..config import Config

Result = tuple[dict[str, Any], int]

_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")
_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}\Z")
_MAX_PATH = 4096


def _err(message: str, status: int = 400) -> Result:
    return {"error": message}, status


def _path_arg(body: dict, key: str = "path") -> str | None:
    value = body.get(key, "")
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > _MAX_PATH or "\x00" in value:
        return None
    return value


# -- Protection (posture + audit trail) ----------------------------------------
# Listing the OS's scheduled tasks takes a couple of seconds on Windows, so the
# report is reused briefly. Anything done in the dashboard that could change it
# (a setting, a schedule, a scan, a rule pack) clears it via invalidate().
_PROTECTION_TTL = 60.0
_protection_cache: tuple[float, dict[str, Any]] | None = None
_cache_lock = threading.Lock()


def invalidate() -> None:
    global _protection_cache
    with _cache_lock:
        _protection_cache = None


def protection(fresh: bool = False) -> Result:
    global _protection_cache
    with _cache_lock:
        cached = _protection_cache
    if cached and not fresh and time.monotonic() - cached[0] < _PROTECTION_TTL:
        return cached[1], 200
    payload = _build_protection()
    with _cache_lock:
        _protection_cache = (time.monotonic(), payload)
    return payload, 200


def _build_protection() -> dict[str, Any]:
    from ..cli import posture_report
    cfg = Config.load()
    report = posture_report(cfg)
    log = audit.AuditLog(cfg)
    trail: dict[str, Any] = {"enabled": log.enabled}
    if log.enabled:
        try:
            v = log.verify()
            trail.update({"ok": bool(v.get("ok")), "entries": v.get("entries", v.get("count", 0)),
                          "problems": list(v.get("problems", []))[:5]})
        except Exception as exc:  # noqa: BLE001
            trail.update({"ok": False, "entries": 0, "problems": [f"could not read the trail: {exc}"]})
        try:
            recent = log.entries(limit=12)
        except Exception:  # noqa: BLE001
            recent = []
        trail["recent"] = [{"ts": e.get("ts", ""), "event": e.get("event", ""),
                            "source": (e.get("details") or {}).get("source", "")}
                           for e in reversed(recent)]
    return {"posture": report, "audit": trail}


# -- Settings ------------------------------------------------------------------
def settings_get() -> Result:
    from ..cli import _resolve_vt_key
    cfg = Config.load()
    try:
        vt = bool(_resolve_vt_key()[0])
    except Exception:  # noqa: BLE001
        vt = False
    return {"settings": settings.describe(cfg), "groups": settings.GROUPS,
            "virustotal_key_set": vt, "data_dir": str(cfg.data_dir)}, 200


def settings_set(body: dict) -> Result:
    key = body.get("key")
    if not isinstance(key, str) or key not in settings.FIELDS:
        return _err("unknown setting")
    try:
        saved, previous = settings.apply(key, body.get("value"), source="dashboard")
    except settings.SettingError as exc:
        return _err(str(exc))
    return {"ok": True, "key": key, "value": saved, "previous": previous}, 200


# -- Schedules -----------------------------------------------------------------
def schedules_get() -> Result:
    from ..scheduler import Scheduler
    sched = Scheduler(Config.load())
    specs = [s.to_dict() for s in sched.list()]
    health: dict[str, Any] = {}
    general: list[str] = []
    try:
        diag, general = sched.diagnose()
        health = {d.name: d.to_dict() for d in diag}
    except Exception as exc:  # noqa: BLE001
        general = [f"could not check the system scheduler: {exc}"]
    for s in specs:
        s["health"] = health.get(s["name"])
    return {"schedules": specs, "notes": general}, 200


def schedules_add(body: dict) -> Result:
    from ..scheduler import Scheduler, SchedulerError, ScheduleSpec
    name = body.get("name")
    kind = body.get("kind")
    if not isinstance(name, str) or not _NAME_RE.match(name):
        return _err("name must be 1-64 letters, digits, '-' or '_'")
    if kind not in ("scan", "sweep"):
        return _err("choose a scan or a sweep")
    target = ""
    if kind == "scan":
        target = _path_arg(body, "target") or ""
        if not target or not Path(target).exists():
            return _err("choose a folder that exists")
    spec = ScheduleSpec(
        name=name, kind=kind, target=target,
        frequency=str(body.get("frequency", "daily")),
        time=str(body.get("time", "03:00")),
        quick=bool(body.get("quick", False)),
        min_severity=str(body.get("min_severity", "low")),
    )
    try:
        detail = Scheduler(Config.load()).add(spec)
    except SchedulerError as exc:
        return _err(str(exc))
    except OSError as exc:
        return _err(f"the system scheduler refused it: {exc}", 500)
    return {"ok": True, "detail": detail}, 200


def schedules_remove(body: dict) -> Result:
    from ..scheduler import Scheduler, SchedulerError
    name = body.get("name")
    if not isinstance(name, str) or not _NAME_RE.match(name):
        return _err("unknown schedule")
    try:
        Scheduler(Config.load()).remove(name)
    except SchedulerError as exc:
        return _err(str(exc), 404)
    return {"ok": True}, 200


# -- Detection rules -----------------------------------------------------------
def rules_get() -> Result:
    from ..rulepacks import RulePackManager
    from ..scanner import Scanner
    cfg = Config.load()
    mgr = RulePackManager(cfg)
    keys = [{"key_id": k["key_id"], "algorithm": k["algorithm"], "name": k["name"], "added": k["added"],
             "public_key": base64.b64encode(k["public_key"]).decode("ascii")}
            for k in mgr.trusted_keys()]
    scanner = Scanner(cfg)
    return {"packs": [p.to_dict() for p in mgr.packs()], "keys": keys,
            "engines": scanner.engine_status(), "active": scanner.active_engines(), "user_rules_dir": str(cfg.rules_user_dir),
            "require_pq": bool(cfg.require_pq_signatures)}, 200


def rules_install(body: dict) -> Result:
    from ..rulepacks import RulePackError, RulePackManager
    source = _path_arg(body)
    if not source:
        return _err("choose a rule pack file")
    path = Path(source)
    if not path.is_file():
        return _err("no such rule pack file")
    sig = Path(str(path) + ".sig")
    try:
        info = RulePackManager().install(path.read_bytes(), sig.read_bytes() if sig.is_file() else None,
                                         allow_unsigned=False)
    except RulePackError as exc:
        return _err(str(exc))
    except OSError as exc:
        return _err(f"could not read the pack: {exc.strerror or exc}")
    return {"ok": True, "pack": info.to_dict()}, 200


def rules_pack_action(body: dict, action: str) -> Result:
    from ..rulepacks import RulePackError, RulePackManager
    name = body.get("name")
    if not isinstance(name, str) or not _NAME_RE.match(name):
        return _err("unknown rule pack")
    try:
        mgr = RulePackManager()
        if action == "rollback":
            return {"ok": True, "pack": mgr.rollback(name).to_dict()}, 200
        mgr.remove(name)
        return {"ok": True}, 200
    except RulePackError as exc:
        return _err(str(exc))


def rules_trust(body: dict) -> Result:
    from ..rulepacks import RulePackError, RulePackManager
    key = body.get("key")
    label = body.get("label", "")
    if not isinstance(key, str) or not key.strip() or len(key) > 8192:
        return _err("paste the publisher's public key")
    if not isinstance(label, str):
        label = ""
    try:
        kid = RulePackManager().trust(key.strip(), label.strip()[:80])
    except RulePackError as exc:
        return _err(str(exc))
    return {"ok": True, "key_id": kid}, 200


def rules_untrust(body: dict) -> Result:
    from ..rulepacks import RulePackError, RulePackManager
    kid = body.get("key_id")
    if not isinstance(kid, str) or not _KEY_ID_RE.match(kid):
        return _err("unknown key")
    try:
        RulePackManager().untrust(kid)
    except RulePackError as exc:
        return _err(str(exc), 404)
    return {"ok": True}, 200


# -- Folder browsing -----------------------------------------------------------
def browse(body: dict) -> Result:
    raw = body.get("path")
    if raw not in (None, "") and not isinstance(raw, str):
        return _err("not a folder")
    try:
        listing = places.list_folder(raw or None, include_files=bool(body.get("files", True)))
    except places.BrowseError as exc:
        return _err(str(exc))
    return {**listing, "places": places.user_places()}, 200


def places_get() -> Result:
    return {"places": places.user_places()}, 200


# -- About / updates -----------------------------------------------------------
def about() -> Result:
    from .. import pqc
    cfg = Config.load()
    tls = pqc.tls_status()
    return {"version": __version__, "data_dir": str(cfg.data_dir), "offline": net.is_offline(cfg),
            "tls": tls, "repo": updates.REPO}, 200


def update_check() -> Result:
    cfg = Config.load()
    try:
        info = updates.check(cfg)
    except net.OfflineError:
        return _err("offline mode is on, so Warden did not contact GitHub", 409)
    except net.NetworkError as exc:
        return _err(str(exc), 502)
    audit.record("update.check", cfg, latest=info["latest"], newer=info["newer"], source="dashboard")
    return info, 200
