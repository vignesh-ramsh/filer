"""Purges `status = "deleted"` filerfile rows once `deleted_at` is older
than the configured grace window (`filer_purge_after_days`, default 30 —
docs §7). This is the ONLY place a filerfile row is ever actually
DELETEd — every other transition is a plain `status` update via
arc.relay.save(), deliberately bypassing arc.relay.delete()'s own
soft-delete/`_trash` path (see FilerFile.json's own field-notes in the
proposal doc for why: one deletion story, not two overlapping ones).

Runs after reconcile.py (3am) so anything reconcile just marked
`deleted` this run still gets its full 30-day window, not purged early
by a scheduling coincidence.
"""

from __future__ import annotations

import arc


@arc.relay.task(queue="default", cron="0 4 * * *")
async def purge_deleted_files() -> None:
    from filer import quarantine, storages

    cutoff = arc.tz.ago(days=arc.filer.purge_after_days())
    # Deliberately unbounded — every eligible row must actually be purged,
    # not just the first DEFAULT_LIST_LIMIT of them each run.
    rows = await arc.relay.list(
        "filerfile",
        fields=["id", "storage", "storage_key"],
        filters={"status": "deleted", "deleted_at": {"lte": cutoff}},
        limit=None,
    )
    for row in rows:
        await (await storages.provider(row["storage"])).delete(row["storage_key"])
        await quarantine.drop(row["storage_key"])  # a file deleted while still waiting to be scanned
        await arc.relay.sql('DELETE FROM "filerfile" WHERE id = $1', row["id"])


@arc.relay.task(queue="default", cron="30 4 * * *")
async def purge_used_links() -> None:
    """Forget the use of one-time links that have expired: an expired link is refused before its use is looked at,
    so the record is no longer needed."""
    await arc.relay.sql('DELETE FROM "filerlinkuse" WHERE expires_at < $1', arc.tz.ago(hours=1))
