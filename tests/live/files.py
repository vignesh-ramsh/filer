"""Uploading a file through the gateway, and the jobs that clean up after files."""

import importlib
import secrets

import arc
import lineup
from arc.testing import http_client, open_transactions, run_checks
from filer import _FileSource

CLEAN_UP = (
    ("filer.tasks.purge", "purge_deleted_files"),
    ("filer.tasks.uploads", "reap_stale_uploads"),
    ("filer.tasks.reconcile", "reconcile_orphaned_files"),
    ("filer.tasks.uploads", "rescan_pending_files"),
)


async def uploads(check):
    password = "Corr3ct-horse-" + secrets.token_hex(6)
    await arc.relay.save(
        "_users",
        {"email": "files@example.com", "password_hash": await arc.authn.hash_password(password), "status": "Active", "has_roles": []},
    )

    async def records():
        return await arc.pgdb.fetch_val("SELECT count(*) FROM filerfile")

    async with http_client() as client:
        await client.post("/login", json={"email": "files@example.com", "password": password})
        headers = {"arc-csrf-token": client.cookies.get("csrf_token") or ""}

        async def upload(content):
            return await client.post("/files/upload", files={"file": ("a.txt", content, "text/plain")}, headers=headers)

        response = await upload(b"hello")
        size = await arc.pgdb.fetch_val("SELECT size_bytes FROM filerfile WHERE file_id = $1", response.json().get("file_id"))
        check("a file sent by a browser is stored", response.status_code == 200 and size == 5, (response.text, size))

        put = _FileSource.put
        held = []

        async def disk_fails(self, *args, **kwargs):
            held.append(await open_transactions())
            raise OSError("the disk fails")

        before = await records()
        _FileSource.put = disk_fails
        response = await upload(b"bye")
        _FileSource.put = put
        got = response.status_code >= 500, held, await records() - before
        check("storing fails: no transaction was held meanwhile, no record is left", got == (True, [0], 0), got)


async def clean_up(check):
    ids = []
    for i in range(3):
        file = await arc.filer.upload(b"x%d" % i, filename=f"{i}.txt", content_type="text/plain", private=True)
        ids.append(file["id"])
    await arc.pgdb.execute("UPDATE filerfile SET status = 'deleted', deleted_at = now() - interval '900 days' WHERE id = ANY($1::uuid[])", ids[:2])
    async with arc.pgdb.acquire() as conn, conn.transaction():
        await conn.execute("SET LOCAL session_replication_role = replica")  # or a trigger sets updated_at to now
        await conn.execute("UPDATE filerfile SET status = 'uploading', updated_at = now() - interval '9 days' WHERE id = $1", ids[2])
    for module, name in CLEAN_UP:
        job = getattr(importlib.import_module(module), name)
        await arc.relay.run_in_transaction(getattr(job.original_func, lineup._ORIGINAL_FN_ATTR))
    left = await arc.pgdb.fetch_val("SELECT count(*) FROM filerfile WHERE id = ANY($1::uuid[])", ids)
    check("long deleted files and an upload that never ended are removed", left == 0, left)


async def main(check):
    await uploads(check)
    await clean_up(check)


run_checks(main)
