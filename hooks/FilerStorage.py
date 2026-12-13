"""hooks/FilerStorage.py - what may be written to a named storage, and what happens around it.

* the row is checked the same way whoever writes it (the admin API, the Data Browser, code): a title that can't be
  changed, a type that can't be changed, an address and secrets that make sense (`filer.storages.clean`);
* a storage that files still use can't be deleted (a file in `deleted` status still has bytes there until the purge
  job removes them, so it counts);
* once a change is committed, the storages are read again, in this process and (by the `filer.storages.changed`
  broadcast) in every other one on this server.
"""

import arc
from filer import storages


@arc.relay.validate
async def check_the_storage(ctx):
    try:
        cleaned = storages.clean(ctx.payload, ctx.old)
    except ValueError as exc:
        arc.relay.throw(str(exc), code="invalid_storage")
    ctx.payload.update(cleaned)  # the checked, trimmed values are what gets written


@arc.relay.before_delete
async def refuse_to_delete_a_storage_in_use(ctx):
    title = (ctx.old or {}).get("title")
    rows = await arc.relay.sql('SELECT COUNT(*) AS n FROM "filerfile" WHERE storage = $1', title)
    if rows and int(rows[0]["n"]) > 0:
        arc.relay.throw(
            f"Storage '{title}' still holds {rows[0]['n']} file(s). Stop its uploads instead, "
            "and delete it once its files are gone.",
            code="storage_in_use",
        )


@arc.relay.after_commit
async def forget_the_cached_storage(ctx):
    # read every storage again here, and tell every other process on this server (filer.storages.changed)
    title = (ctx.new or ctx.old or {}).get("title")
    storages.invalidate(title)
