"""User-changeable settings: one table for the CLI (``warden config``) and the
dashboard's Settings page, so both validate and record changes the same way.
"""

from __future__ import annotations

from typing import Any

from . import audit
from .config import Config

# name -> (type, help). The order is the order shown to people.
FIELDS: dict[str, tuple[type, str]] = {
    "online_hash_lookup": (bool, "Enable online hash reputation by default."),
    "offline": (bool, "Hard switch: never use the network (overrides online lookups)."),
    "use_clamav": (bool, "Use ClamAV if its binaries are on PATH."),
    "follow_symlinks": (bool, "Follow symlinks when walking folders."),
    "scan_archives": (bool, "Look inside zip/tar/gzip archives (bounded)."),
    "check_signatures": (bool, "Ask the OS for the publisher signature of flagged executables."),
    "quarantine_encryption": (bool, "Seal newly quarantined files with AES-256-GCM (key in the OS secret store)."),
    "quarantine_retention_days": (int, "Age in days used by 'quarantine purge --expired' (0 = keep until deleted)."),
    "history_retention_days": (int, "Automatically delete saved reports older than this many days (0 = keep)."),
    "require_pq_signatures": (bool, "Accept only post-quantum hybrid (Ed25519 + ML-DSA-65) rule-pack signatures."),
    "audit_log": (bool, "Keep the append-only audit trail of actions (see 'warden audit')."),
    "max_scan_bytes": (int, "Max file size (bytes) for deep content scanning."),
}

GROUPS: list[tuple[str, str]] = [
    ("scanning", "Scanning"),
    ("privacy", "Privacy and online lookups"),
    ("storage", "Quarantine and history"),
    ("security", "Security"),
]

# Plain-language labels and help for the Settings page.
UI: dict[str, dict[str, Any]] = {
    "scan_archives": {"group": "scanning", "label": "Look inside archives",
                      "help": "Scan the files inside zip, tar and gzip archives (with safety limits)."},
    "use_clamav": {"group": "scanning", "label": "Use ClamAV when installed",
                   "help": "Add ClamAV's signatures to every scan if ClamAV is installed on this computer."},
    "check_signatures": {"group": "scanning", "label": "Check publisher signatures",
                         "help": "Ask the operating system who signed a flagged program."},
    "follow_symlinks": {"group": "scanning", "label": "Follow symbolic links",
                        "help": "Follow links to other folders while scanning. Off avoids scanning the same files twice."},
    "max_scan_bytes": {"group": "scanning", "label": "Largest file to scan in depth",
                       "help": "Bigger files are still hashed in full; only the first part is scanned for content.",
                       "unit": "MB", "scale": 1024 * 1024, "min": 1},
    "online_hash_lookup": {"group": "privacy", "label": "Check file hashes online",
                           "help": "Look up flagged files' fingerprints (never the files) with reputation services."},
    "offline": {"group": "privacy", "label": "Offline mode",
                "help": "Never use the network for anything. Overrides every online option."},
    "quarantine_encryption": {"group": "storage", "label": "Encrypt quarantined files",
                              "help": "Seal new quarantined files with AES-256-GCM. The key is kept in your OS secret store."},
    "quarantine_retention_days": {"group": "storage", "label": "Quarantine retention",
                                  "help": "How old a quarantined file must be before 'purge expired' removes it. 0 keeps files until you delete them.",
                                  "unit": "days", "min": 0},
    "history_retention_days": {"group": "storage", "label": "Report history retention",
                               "help": "Delete saved scan reports older than this. 0 keeps them all.",
                               "unit": "days", "min": 0},
    "audit_log": {"group": "security", "label": "Keep the audit trail",
                  "help": "A tamper-evident record of scans, quarantine actions and setting changes."},
    "require_pq_signatures": {"group": "security", "label": "Require post-quantum rule signatures",
                              "help": "Only accept detection-rule packs signed with a post-quantum hybrid key."},
}


class SettingError(ValueError):
    pass


def parse_bool(value: str) -> bool:
    v = value.strip().lower()
    if v in ("1", "true", "yes", "on", "y"):
        return True
    if v in ("0", "false", "no", "off", "n"):
        return False
    raise ValueError(f"expected true/false, got {value!r}")


def coerce(key: str, value: Any) -> Any:
    """Validate a new value (a string from the CLI, or JSON from the page)."""
    if key not in FIELDS:
        raise SettingError(f"unknown setting {key!r}")
    typ = FIELDS[key][0]
    try:
        if typ is bool:
            if isinstance(value, bool):
                return value
            if isinstance(value, str):
                return parse_bool(value)
            raise ValueError(f"expected true/false, got {value!r}")
        if isinstance(value, bool):           # bool is an int subclass; refuse it here
            raise ValueError(f"expected a whole number, got {value!r}")
        if isinstance(value, float) and not value.is_integer():
            raise ValueError(f"expected a whole number, got {value!r}")
        return int(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise SettingError(f"invalid value for {key}: {exc}") from None


def apply(key: str, value: Any, *, source: str = "cli") -> tuple[Any, Any]:
    """Save one setting and record it in the audit trail. Returns
    ``(saved, previous)``; ``saved`` may differ from the request when the value
    was clamped to its allowed range."""
    coerced = coerce(key, value)
    # CLI records keep their original shape; other sources say where they came from.
    extra = {} if source == "cli" else {"source": source}
    cfg = Config.load()
    previous = getattr(cfg, key)
    # Record a change that switches the audit trail off while it is still on.
    if key == "audit_log" and previous and not coerced:
        audit.record("config.set", cfg, setting=key, value=False, previous=True, **extra)
    setattr(cfg, key, coerced)
    cfg.save()
    saved = getattr(Config.load(), key)
    if key != "audit_log" or saved:
        audit.record("config.set", Config.load(), setting=key, value=saved, previous=previous, **extra)
    return saved, previous


def describe(cfg: Config | None = None) -> list[dict[str, Any]]:
    """Every setting with its current value, for the Settings page."""
    cfg = cfg or Config.load()
    defaults = Config()
    out = []
    for key, (typ, cli_help) in FIELDS.items():
        ui = UI.get(key, {})
        out.append({"key": key, "type": "bool" if typ is bool else "int",
                    "label": ui.get("label", key), "help": ui.get("help", cli_help),
                    "group": ui.get("group", "scanning"), "unit": ui.get("unit"),
                    "scale": ui.get("scale", 1), "min": ui.get("min"),
                    "value": getattr(cfg, key), "default": getattr(defaults, key)})
    return out
