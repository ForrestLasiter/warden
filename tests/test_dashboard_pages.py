"""Dashboard pages added in 0.9: Protection, Schedules, Detection rules,
Settings, About/update check, and folder browsing. Each goes through the real
HTTP handler, so the token / origin checks apply exactly as in use."""
# The shared `srv` fixture is imported, then requested by name in each test.
# ruff: noqa: F811
from __future__ import annotations

import base64
import json
from dataclasses import asdict

import pytest
from test_dashboard_features import call, srv  # noqa: F401  (fixture)

from warden import audit, net, places, settings, updates
from warden.config import Config
from warden.scheduler import Scheduler


@pytest.fixture(autouse=True)
def no_os_scheduler(monkeypatch):
    """Never touch the real Task Scheduler / crontab from a test."""
    installed: list[str] = []
    monkeypatch.setattr(Scheduler, "_install_os_task", lambda self, spec: installed.append(spec.name) or "ok")
    monkeypatch.setattr(Scheduler, "_remove_os_task", lambda self, name: None)
    monkeypatch.setattr(Scheduler, "diagnose", lambda self: ([], []))
    return installed


# -- every new endpoint is behind the token -----------------------------------
@pytest.mark.parametrize("method,path", [
    ("GET", "/api/protection"), ("GET", "/api/settings"), ("GET", "/api/schedules"),
    ("GET", "/api/rules"), ("GET", "/api/places"), ("GET", "/api/about"),
    ("POST", "/api/settings"), ("POST", "/api/schedules/add"), ("POST", "/api/schedules/remove"),
    ("POST", "/api/rules/install"), ("POST", "/api/rules/rollback"), ("POST", "/api/rules/remove"),
    ("POST", "/api/rules/trust"), ("POST", "/api/rules/untrust"), ("POST", "/api/browse"),
    ("POST", "/api/update-check"),
])
def test_new_endpoints_need_the_token(srv, method, path):
    status, _, data = call(srv, method, path, {} if method == "POST" else None, token=False)
    assert status == 403 and data["error"] == "unauthorized"


def test_new_posts_refuse_cross_origin(srv):
    status, _, _ = call(srv, "POST", "/api/settings", {"key": "offline", "value": True},
                        headers={"Origin": "https://evil.example"})
    assert status == 403
    assert Config.load().offline is False


# -- protection ----------------------------------------------------------------
def test_protection_reports_posture_and_audit_trail(srv):
    audit.record("test.event", Config.load(), source="dashboard")
    status, _, data = call(srv, "GET", "/api/protection")
    assert status == 200
    ids = {c["id"] for c in data["posture"]["checks"]}
    assert {"post_quantum", "schedule", "last_scan", "realtime"} <= ids
    trail = data["audit"]
    assert trail["enabled"] is True and trail["ok"] is True and trail["entries"] >= 1
    assert trail["recent"][0]["event"] == "test.event"


# -- settings ------------------------------------------------------------------
def test_settings_lists_every_field_with_its_value(srv):
    status, _, data = call(srv, "GET", "/api/settings")
    assert status == 200
    keys = [s["key"] for s in data["settings"]]
    assert keys == list(settings.FIELDS)
    by_key = {s["key"]: s for s in data["settings"]}
    assert by_key["scan_archives"]["type"] == "bool" and by_key["scan_archives"]["value"] is True
    assert by_key["max_scan_bytes"]["type"] == "int" and by_key["max_scan_bytes"]["unit"] == "MB"
    assert {g for g, _ in data["groups"]} >= {s["group"] for s in data["settings"]}
    assert data["virustotal_key_set"] is False      # never the key itself
    assert "virustotal_api_key" not in json.dumps(data)


def test_changing_a_setting_saves_and_is_audited(srv):
    status, _, data = call(srv, "POST", "/api/settings", {"key": "scan_archives", "value": False})
    assert status == 200 and data["value"] is False and data["previous"] is True
    assert Config.load().scan_archives is False
    last = audit.AuditLog(Config.load()).entries(limit=1)[0]
    assert last["event"] == "config.set"
    assert last["details"] == {"setting": "scan_archives", "value": False, "previous": True,
                               "source": "dashboard"}


@pytest.mark.parametrize("body", [
    {"key": "nope", "value": True},
    {"key": "virustotal_api_key", "value": "x"},      # not a settable field
    {"key": "data_dir", "value": "/tmp"},
    {"key": "scan_archives", "value": "maybe"},
    {"key": "scan_archives", "value": 3},
    {"key": "history_retention_days", "value": True},
    {"key": "history_retention_days", "value": 1.5},
    {"key": "history_retention_days", "value": "ten"},
    {"key": ["scan_archives"], "value": True},
])
def test_bad_settings_are_refused(srv, body):
    before = asdict(Config.load())
    status, _, data = call(srv, "POST", "/api/settings", body)
    assert status == 400 and data["error"]
    assert asdict(Config.load()) == before


def test_numbers_are_clamped_like_the_cli(srv):
    status, _, data = call(srv, "POST", "/api/settings", {"key": "history_retention_days", "value": -5})
    assert status == 200 and data["value"] == Config.load().history_retention_days >= 0


# -- schedules -----------------------------------------------------------------
def test_schedule_add_list_remove(srv, tmp_path, no_os_scheduler):
    target = tmp_path / "docs"
    target.mkdir()
    status, _, _ = call(srv, "POST", "/api/schedules/add",
                        {"name": "nightly", "kind": "scan", "target": str(target),
                         "frequency": "daily", "time": "02:30", "min_severity": "medium"})
    assert status == 200 and no_os_scheduler == ["nightly"]
    _, _, data = call(srv, "GET", "/api/schedules")
    (s,) = data["schedules"]
    assert (s["name"], s["kind"], s["target"], s["time"], s["min_severity"]) == \
        ("nightly", "scan", str(target), "02:30", "medium")
    status, _, _ = call(srv, "POST", "/api/schedules/remove", {"name": "nightly"})
    assert status == 200
    assert call(srv, "GET", "/api/schedules")[2]["schedules"] == []


@pytest.mark.parametrize("body,needle", [
    ({"name": "bad name!", "kind": "sweep"}, "name"),
    ({"name": "x", "kind": "delete"}, "scan or a sweep"),
    ({"name": "x", "kind": "scan", "target": "/definitely/not/here"}, "exists"),
    ({"name": "x", "kind": "sweep", "frequency": "yearly"}, "frequency"),
    ({"name": "x", "kind": "sweep", "time": "25:00"}, "time"),
    ({"name": "x", "kind": "sweep", "min_severity": "loud"}, "severity"),
])
def test_bad_schedules_are_refused(srv, body, needle, no_os_scheduler):
    status, _, data = call(srv, "POST", "/api/schedules/add", body)
    assert status == 400 and needle in data["error"].lower()
    assert no_os_scheduler == []


@pytest.mark.parametrize("name", ["nightly\n", "nightly\r\n", "\nnightly"])
def test_schedule_names_with_newlines_are_refused(srv, name, no_os_scheduler):
    """A trailing newline used to slip past a `^...$` pattern; it would land in
    a cron line."""
    status, _, _ = call(srv, "POST", "/api/schedules/add", {"name": name, "kind": "sweep"})
    assert status == 400 and no_os_scheduler == []


def test_removing_an_unknown_schedule_is_404(srv):
    assert call(srv, "POST", "/api/schedules/remove", {"name": "ghost"})[0] == 404
    assert call(srv, "POST", "/api/schedules/remove", {"name": "../x"})[0] == 400


# -- detection rules -----------------------------------------------------------
def _signed_pack(tmp_path, name="extra", version=1):
    from warden import rulepacks
    src = tmp_path / f"src-{version}"
    src.mkdir()
    (src / "r.yar").write_text('rule t { strings: $a = "warden-test-marker" condition: $a }')
    pack = rulepacks.build_pack(src, name, version)
    priv, pub = rulepacks.generate_keypair(hybrid=True)
    path = tmp_path / f"{name}-{version}.wrp"
    path.write_bytes(pack)
    (tmp_path / f"{name}-{version}.wrp.sig").write_bytes(rulepacks.sign_pack(pack, priv))
    return path, pub


def test_rules_trust_install_rollback_untrust(srv, tmp_path):
    pytest.importorskip("yara_x")
    p1, pub = _signed_pack(tmp_path)
    key_b64 = base64.b64encode(pub).decode()
    # Untrusted signer: refused.
    status, _, data = call(srv, "POST", "/api/rules/install", {"path": str(p1)})
    assert status == 400
    status, _, data = call(srv, "POST", "/api/rules/trust", {"key": key_b64, "label": "Test publisher"})
    assert status == 200
    kid = data["key_id"]
    status, _, data = call(srv, "POST", "/api/rules/install", {"path": str(p1)})
    assert status == 200 and data["pack"]["name"] == "extra" and data["pack"]["algorithm"] == "ed25519+ml-dsa-65"
    _, _, listing = call(srv, "GET", "/api/rules")
    assert [p["name"] for p in listing["packs"]] == ["extra"]
    assert listing["keys"][0]["key_id"] == kid and listing["keys"][0]["name"] == "Test publisher"
    assert call(srv, "POST", "/api/rules/untrust", {"key_id": kid})[0] == 200
    assert call(srv, "GET", "/api/rules")[2]["keys"] == []


def test_unsigned_packs_cannot_be_installed_from_the_dashboard(srv, tmp_path):
    pytest.importorskip("yara_x")
    p1, _ = _signed_pack(tmp_path)
    (tmp_path / (p1.name + ".sig")).unlink()
    status, _, data = call(srv, "POST", "/api/rules/install", {"path": str(p1), "allow_unsigned": True})
    assert status == 400 and "signature" in data["error"]


@pytest.mark.parametrize("path,body", [
    ("/api/rules/install", {"path": ""}),
    ("/api/rules/install", {"path": "/no/such/pack.wrp"}),
    ("/api/rules/install", {"path": 7}),
    ("/api/rules/rollback", {"name": "../../etc"}),
    ("/api/rules/remove", {"name": ""}),
    ("/api/rules/trust", {"key": "not base64 !!"}),
    ("/api/rules/untrust", {"key_id": "../x"}),
])
def test_bad_rule_requests_are_refused(srv, path, body):
    status, _, data = call(srv, "POST", path, body)
    assert status in (400, 404) and data["error"]


# -- browsing ------------------------------------------------------------------
def test_browse_lists_folders_first_without_reading_files(srv, tmp_path):
    (tmp_path / "b-folder").mkdir()
    (tmp_path / "A-file.txt").write_text("secret contents")
    status, _, data = call(srv, "POST", "/api/browse", {"path": str(tmp_path)})
    assert status == 200
    names = [e["name"] for e in data["entries"]]
    assert names.index("b-folder") < names.index("A-file.txt")
    assert "secret contents" not in json.dumps(data)
    assert data["parent"] == str(tmp_path.parent)
    folders_only = call(srv, "POST", "/api/browse", {"path": str(tmp_path), "files": False})[2]
    assert all(e["dir"] for e in folders_only["entries"])


def test_browse_with_no_path_lists_roots(srv):
    status, _, data = call(srv, "POST", "/api/browse", {})
    assert status == 200 and data["entries"] and all(e["dir"] for e in data["entries"])
    assert data["parent"] is None


@pytest.mark.parametrize("bad", ["relative/path", "/no/such/folder/here", "a\x00b", 12, "x" * 5000])
def test_browse_refuses_bad_paths(srv, bad):
    status, _, data = call(srv, "POST", "/api/browse", {"path": bad})
    assert status == 400 and data["error"]


def test_browse_caps_huge_folders(srv, tmp_path, monkeypatch):
    monkeypatch.setattr(places, "MAX_ENTRIES", 3)
    for i in range(5):
        (tmp_path / f"f{i}").write_text("x")
    data = call(srv, "POST", "/api/browse", {"path": str(tmp_path)})[2]
    assert len(data["entries"]) == 3 and data["truncated"] is True


def test_places_only_lists_existing_folders(home):
    (home / "Downloads").mkdir()
    found = {p["name"]: p["path"] for p in places.user_places()}
    assert "Home" in found
    for path in found.values():
        assert places.Path(path).is_dir()


# -- about + update check ------------------------------------------------------
def test_about(srv):
    from warden import __version__
    status, _, data = call(srv, "GET", "/api/about")
    assert status == 200 and data["version"] == __version__ and "openssl" in data["tls"]


def test_update_check_is_refused_offline(srv, monkeypatch):
    import httpx

    def no_network(*a, **k):
        raise AssertionError("contacted the network in offline mode")
    monkeypatch.setattr(httpx, "get", no_network)
    call(srv, "POST", "/api/settings", {"key": "offline", "value": True})
    status, _, data = call(srv, "POST", "/api/update-check", {})
    assert status == 409 and "offline" in data["error"]


class _Resp:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def test_update_check_reports_a_newer_release(srv, monkeypatch):
    monkeypatch.setattr(net, "get", lambda url, **k: _Resp(200, {
        "tag_name": "v99.0.0", "html_url": "https://github.com/ForrestLasiter/warden/releases/tag/v99.0.0"}))
    status, _, data = call(srv, "POST", "/api/update-check", {})
    assert status == 200 and data["newer"] is True and data["latest"] == "99.0.0"
    assert data["url"].endswith("/v99.0.0")
    assert audit.AuditLog(Config.load()).entries(limit=1)[0]["event"] == "update.check"


def test_update_check_never_links_off_github(srv, monkeypatch):
    monkeypatch.setattr(net, "get", lambda url, **k: _Resp(200, {
        "tag_name": "v99.0.0", "html_url": "https://evil.example/download"}))
    assert call(srv, "POST", "/api/update-check", {})[2]["url"] == updates.RELEASES


@pytest.mark.parametrize("resp", [_Resp(500, {}), _Resp(200, ValueError("bad json")), _Resp(200, {"name": "x"})])
def test_update_check_failures_are_reported(srv, monkeypatch, resp):
    monkeypatch.setattr(net, "get", lambda url, **k: resp)
    status, _, data = call(srv, "POST", "/api/update-check", {})
    assert status == 502 and data["error"]


def test_version_comparison():
    assert updates.is_newer("0.10.0", "0.9.0")
    assert updates.is_newer("1.0.0", "0.99.9")
    assert not updates.is_newer("0.9.0", "0.9.0")
    assert not updates.is_newer("0.8.1", "0.9.0")
    assert not updates.is_newer("garbage", "0.9.0")
