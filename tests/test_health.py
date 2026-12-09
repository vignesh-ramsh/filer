"""filer's health(): every storage with its own status, and the antivirus engine."""

import asyncio
from types import SimpleNamespace

import pytest

from filer import FilerProvider, storages


class _Storage:
    def __init__(self, result=None, error=None, delay=0.0):
        self._result, self._error, self._delay = result, error, delay

    async def check(self):
        await asyncio.sleep(self._delay)
        if self._error:
            raise self._error
        return self._result


@pytest.fixture
def filer(monkeypatch):
    provider = FilerProvider(None)
    state = SimpleNamespace(
        listed=[
            {"title": "local", "kind": "local", "files": 10},
            {"title": "s3", "kind": "s3", "files": 5},
        ],
        storage={"local": _Storage({"ok": True, "detail": "Writable", "ms": 2}), "s3": _Storage({"ok": True, "detail": "Bucket reachable", "ms": 80})},
        av={"connected": True, "version": "ClamAV 1.4", "socket": "/s.ctl", "scan_private": True, "scan_public": False, "pending_scans": 0},
    )

    async def list_storages():
        return state.listed

    async def provider_for(title):
        return state.storage[title]

    async def antivirus_status():
        return state.av

    monkeypatch.setattr(storages, "list_storages", list_storages)
    monkeypatch.setattr(storages, "provider", provider_for)
    monkeypatch.setattr(provider, "antivirus_status", antivirus_status)
    monkeypatch.setattr(FilerProvider, "_STORAGE_HEALTH_TIMEOUT", 0.2)
    return provider, state


def _by_label(report):
    return {c["label"]: c for c in report["checks"]}


def test_every_storage_and_the_scanner_get_a_check_and_the_counts_are_shown(filer):
    provider, _ = filer
    report = asyncio.run(provider.health())
    checks = _by_label(report)
    assert checks["Storage local (local)"]["status"] == "ok" and checks["Storage local (local)"]["ms"] == 2
    assert checks["Storage s3 (s3)"]["detail"] == "Bucket reachable"
    assert checks["Antivirus (ClamAV)"] == {"label": "Antivirus (ClamAV)", "status": "ok", "detail": "Connected ClamAV 1.4; scanning private uploads"}
    assert {m["label"]: m["value"] for m in report["metrics"]} == {"Configured storages": 2, "Healthy storages": 2, "Files stored": 15}
    assert report["ok"] is True


def test_a_storage_that_fails_or_hangs_is_down_and_the_others_still_answer(filer):
    provider, state = filer
    state.storage["s3"] = _Storage({"ok": False, "detail": "AccessDenied", "ms": 5})
    state.listed.append({"title": "slow", "kind": "s3", "files": 0})
    state.storage["slow"] = _Storage({"ok": True, "detail": "x"}, delay=5)
    report = asyncio.run(provider.health())
    checks = _by_label(report)
    assert checks["Storage s3 (s3)"]["status"] == "down" and checks["Storage local (local)"]["status"] == "ok"
    assert checks["Storage slow (s3)"]["status"] == "down" and "No answer" in checks["Storage slow (s3)"]["detail"]
    assert report["ok"] is False
    assert {m["label"]: m["value"] for m in report["metrics"]}["Healthy storages"] == 1


def test_scanner_down_while_scanning_is_on_is_a_fault_with_the_backlog(filer):
    provider, state = filer
    state.av.update(connected=False, version=None, pending_scans=4, scan_public=True)
    report = asyncio.run(provider.health())
    av = _by_label(report)["Antivirus (ClamAV)"]
    assert av["status"] == "down" and "/s.ctl" in av["detail"] and "4 file(s) waiting" in av["detail"]
    assert {m["label"]: m["value"] for m in report["metrics"]}["Files awaiting a scan"] == 4
    assert report["ok"] is False


def test_scanner_down_while_scanning_is_off_is_not_a_fault(filer):
    provider, state = filer
    state.av.update(connected=False, version=None, scan_private=False, scan_public=False)
    report = asyncio.run(provider.health())
    assert _by_label(report)["Antivirus (ClamAV)"] == {"label": "Antivirus (ClamAV)", "status": "ok", "detail": "Not connected; scanning is off"}
    assert report["ok"] is True


def test_a_database_that_fails_makes_the_card_down(monkeypatch):
    async def boom():
        raise RuntimeError("no database")

    monkeypatch.setattr(storages, "list_storages", boom)
    report = asyncio.run(FilerProvider(None).health())
    assert report["ok"] is False and report["checks"][0]["status"] == "down"


def test_paths_on_the_page_are_short_never_where_the_machine_keeps_things(filer, monkeypatch):
    from pathlib import Path

    monkeypatch.setattr("arc.runtime.find_project_root", lambda *a, **k: Path("/Users/me/arc-desk"))
    provider, state = filer
    state.storage["local"] = _Storage({"ok": True, "detail": "/Users/me/arc-desk/files is writable", "ms": 1})
    state.storage["s3"] = _Storage(error=RuntimeError("/srv/data/store/x is not a writable folder"))
    state.av.update(connected=False, version=None, socket="/var/run/clamav/clamd.ctl")
    report = asyncio.run(provider.health())
    checks = _by_label(report)
    assert checks["Storage local (local)"]["detail"] == "arc-desk/files is writable"
    assert checks["Storage s3 (s3)"]["detail"] == "RuntimeError: store/x is not a writable folder"
    assert "clamav/clamd.ctl" in checks["Antivirus (ClamAV)"]["detail"]
    for check in report["checks"]:
        assert "/Users" not in check["detail"] and "/var/run" not in check["detail"] and "/srv" not in check["detail"]
