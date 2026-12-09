"""The dashboard's own app window and quit-on-close behaviour."""

from __future__ import annotations

import sys
import threading
import time

import pytest
from test_dashboard_features import call, srv  # noqa: F401  (fixture)

from warden.gui import server as gui
from warden.gui import window


def test_windows_prefers_edge(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    for var in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        monkeypatch.setenv(var, str(tmp_path / var))
    chrome = tmp_path / "ProgramFiles" / "Google" / "Chrome" / "Application" / "chrome.exe"
    chrome.parent.mkdir(parents=True)
    chrome.write_text("")
    assert window.find_app_browser() == chrome
    edge = tmp_path / "LOCALAPPDATA" / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    edge.parent.mkdir(parents=True)
    edge.write_text("")
    assert window.find_app_browser() == edge


def test_no_browser_means_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    for var in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        monkeypatch.setenv(var, str(tmp_path / "empty"))
    assert window.find_app_browser() is None
    assert window.open_app_window("http://127.0.0.1:8787/") is False


def test_opens_app_window_without_a_shell(tmp_path, monkeypatch):
    browser = tmp_path / "msedge.exe"
    monkeypatch.setattr(window, "find_app_browser", lambda: browser)
    seen = {}

    def fake_popen(args, **kwargs):
        seen["args"], seen["kwargs"] = args, kwargs

    monkeypatch.setattr(window.subprocess, "Popen", fake_popen)
    assert window.open_app_window("http://127.0.0.1:8787/") is True
    assert seen["args"][0] == str(browser)
    assert seen["args"][1] == "--app=http://127.0.0.1:8787/"
    assert "shell" not in seen["kwargs"]


@pytest.mark.parametrize("url", ["https://example.com/", "http://192.168.1.5:8787/", "file:///C:/x",
                                 "http://127.0.0.1.evil.com/", "javascript:alert(1)"])
def test_only_our_loopback_dashboard_is_opened(url, monkeypatch):
    monkeypatch.setattr(window, "find_app_browser", lambda: (_ for _ in ()).throw(AssertionError))
    assert window.open_app_window(url) is False


class _FakeServer:
    def __init__(self):
        self.stopped = threading.Event()

    def shutdown(self):
        self.stopped.set()


def test_closing_the_window_quits_after_the_grace_period(monkeypatch):
    monkeypatch.setattr(gui, "JOBS", gui.JobManager())
    life, fake = gui.Lifecycle(grace=0.05), _FakeServer()
    life.attach(fake, exit_on_close=True)
    assert life.closing() is True
    assert fake.stopped.wait(2)


def test_a_reload_does_not_quit(monkeypatch):
    monkeypatch.setattr(gui, "JOBS", gui.JobManager())
    life, fake = gui.Lifecycle(grace=0.2), _FakeServer()
    life.attach(fake, exit_on_close=True)
    life.closing()
    life.touch()                 # the reloaded page asked for something
    time.sleep(0.4)
    assert not fake.stopped.is_set()


def test_browser_tab_mode_never_quits_on_close(monkeypatch):
    life, fake = gui.Lifecycle(grace=0.01), _FakeServer()
    life.attach(fake, exit_on_close=False)
    assert life.closing() is False
    time.sleep(0.1)
    assert not fake.stopped.is_set()


def test_closing_endpoint_needs_the_token(srv):  # noqa: F811
    assert call(srv, "POST", "/api/closing", {}, token=False)[0] == 403
    status, _headers, body = call(srv, "POST", "/api/closing", {})
    assert status == 200 and body["quitting"] is False   # the test server opened no window


def test_client_gone_detects_a_hang_up():
    import socket
    a, b = socket.socketpair()
    try:
        start = time.monotonic()
        assert gui._client_gone(a, 0.3) is False and time.monotonic() - start >= 0.25   # still there
        b.close()
        assert gui._client_gone(a, 5) is True                                            # hung up
    finally:
        a.close()


def test_quit_waits_for_the_last_window(monkeypatch):
    monkeypatch.setattr(gui, "JOBS", gui.JobManager())
    life, fake = gui.Lifecycle(grace=0.05), _FakeServer()
    life.attach(fake, exit_on_close=True)
    life.watch_start()
    life.watch_start()                       # two windows
    life.watch_end(disconnected=True)        # one closes
    time.sleep(0.2)
    assert not fake.stopped.is_set()
    life.watch_end(disconnected=True)        # the last one closes
    assert fake.stopped.wait(2)


def test_alive_returns_at_once_in_browser_tab_mode(srv):  # noqa: F811
    start = time.monotonic()
    status, _headers, body = call(srv, "POST", "/api/alive", {})
    assert status == 200 and body == {"watch": False} and time.monotonic() - start < 5
    assert call(srv, "POST", "/api/alive", {}, token=False)[0] == 403
