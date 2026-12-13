"""Named storages are kept in memory (filer.storages._storages): an upload, a download and every page's security
policy use them without a query, and the page policy never waits for the database, even when it is frozen."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

import arc
from filer import storages

RELAXED = {"id": "1", "title": "launch-videos", "kind": "s3", "bucket": "videos", "region": "eu-west-1",
           "redirect_always": True, "options": {"public_endpoint": "https://cdn.example.com"}}
PLAIN = {"id": "2", "title": "contracts-vault", "kind": "s3", "bucket": "contracts", "region": "eu-west-1"}


class Table:
    """The filerstorage table, as relay.list reads it: counts the reads, can hang (a frozen database)."""

    def __init__(self, *rows):
        self.rows = list(rows)
        self.reads = 0
        self.gate: asyncio.Event | None = None

    async def list(self, table, **kwargs):
        assert table == "filerstorage"
        self.reads += 1
        rows = [dict(r) for r in self.rows]
        if self.gate is not None:
            await self.gate.wait()
        return rows


@pytest.fixture
def table(monkeypatch):
    table = Table(RELAXED, PLAIN)
    monkeypatch.setattr(arc, "relay", SimpleNamespace(list=table.list), raising=False)
    storages._storages.reset()
    yield table
    if table.gate is not None:
        table.gate.set()
    storages._storages.reset()


async def settle():
    for _ in range(5):
        await asyncio.sleep(0)


async def test_storages_and_the_page_policy_come_from_one_read(table):
    assert (await storages.provider("contracts-vault")).config.bucket == "contracts"
    sources = await storages.csp_sources()
    assert sources == {key: ["https://cdn.example.com"] for key in ("img-src", "frame-src", "media-src")}
    for _ in range(100):
        await storages.csp_sources()
        await storages.provider("launch-videos")
    assert table.reads == 1


async def test_the_page_policy_never_waits_on_a_frozen_database(table):
    await storages.csp_sources()
    table.gate = asyncio.Event()  # frozen
    table.rows = [PLAIN]  # and the relaxed storage was made strict
    storages.invalidate("launch-videos", broadcast=False)
    loop = asyncio.get_running_loop()
    started = loop.time()
    for _ in range(50):
        assert (await storages.csp_sources())["img-src"] == ["https://cdn.example.com"]
    assert loop.time() - started < 0.1
    await settle()
    assert (await storages.csp_sources())["img-src"] == ["https://cdn.example.com"]  # still, while it is read
    assert table.reads == 2  # one read under way, not one per page
    table.gate.set()
    table.gate = None
    await settle()
    assert await storages.csp_sources() == {}


async def test_a_process_that_starts_while_the_database_is_frozen_serves_the_strict_policy(table):
    table.gate = asyncio.Event()
    loop = asyncio.get_running_loop()
    started = loop.time()
    assert await storages.csp_sources() == {}  # the first page waits at most _CSP_COLD_WAIT_SECONDS
    assert loop.time() - started < storages._CSP_COLD_WAIT_SECONDS + 0.3
    started = loop.time()
    for _ in range(20):
        assert await storages.csp_sources() == {}
    assert loop.time() - started < 0.05  # the rest do not wait at all
    table.gate.set()
    table.gate = None
    await settle()
    assert (await storages.csp_sources())["img-src"] == ["https://cdn.example.com"]


async def test_a_write_in_this_process_is_used_by_the_next_upload_at_once(table):
    assert (await storages.provider("contracts-vault")).uploads_enabled
    table.rows = [RELAXED, {**PLAIN, "uploads_enabled": False}]
    storages.invalidate("contracts-vault", broadcast=False)
    assert not (await storages.provider("contracts-vault")).uploads_enabled


async def test_a_storage_made_a_moment_ago_elsewhere_is_found_and_an_unknown_one_costs_a_read_a_second(table):
    await storages.provider("contracts-vault")
    table.rows.append({"id": "3", "title": "fresh-bucket", "kind": "s3", "bucket": "fresh"})
    storages._storages._read_at -= storages._MISS_REREAD_SECONDS  # the copy is over a second old
    assert (await storages.provider("fresh-bucket")).config.bucket == "fresh"
    reads = table.reads
    for _ in range(20):
        with pytest.raises(storages.UnknownStorage):
            await storages.provider("no-such-storage")
    assert table.reads == reads  # the copy was just read: no read per unknown title


async def test_a_bad_row_leaves_out_only_that_storage(table):
    table.rows.append({"id": "4", "title": "broken", "kind": "s3", "redirect_over_mb": "lots"})
    assert (await storages.provider("contracts-vault")).config.bucket == "contracts"
    with pytest.raises(storages.UnknownStorage):
        await storages.provider("broken")


async def test_a_write_tells_the_other_processes(table, monkeypatch):
    sent = []
    monkeypatch.setattr(arc.events, "broadcast", sent.append)
    storages.invalidate("contracts-vault")
    assert sent == [storages.CHANGED_EVENT]
