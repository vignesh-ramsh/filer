"""filer.quarantine
------------------
Where a file waits while it is scanned, when it is headed for a remote storage (S3, Crate).

A file for a remote storage is NOT sent there first and scanned afterwards. It is kept on this server, in
`.quarantine/` under the local storage root, scanned there, and sent to its storage only when the verdict lets it
be served (`clean`, or `skipped` = not scanned). An infected file never leaves the server, and no scan has to read
the file back from remote storage.

The file is called by its storage key, so one key names it here and in its storage. A file is "held" while its
`filerfile` row is `pending` and this file exists; the scan job decides what happens next (filer/__init__.py,
`_scan`), and `drop` removes it once it has been sent on, found infected, or deleted.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

from filer import storages

QUARANTINE_DIR = ".quarantine"


def key_of(storage_key: str) -> str:
    return f"{QUARANTINE_DIR}/{storage_key}"


async def hold(source, storage_key: str, content_type: str, filename: str | None) -> None:
    """Keep the upload in quarantine (a spool file is moved in, nothing is copied when it can be avoided)."""
    local = await storages.provider(storages.LOCAL)
    await source.put(local, key_of(storage_key), content_type, filename)


async def path_of(storage_key: str) -> Path | None:
    """The held file, or None when nothing is held under this key."""
    local = await storages.provider(storages.LOCAL)
    path = local.path_of(key_of(storage_key))
    return path if await asyncio.to_thread(path.is_file) else None


async def drop(storage_key: str) -> None:
    """Remove the held file (not an error when there is none)."""
    local = await storages.provider(storages.LOCAL)
    try:
        await local.delete(key_of(storage_key))
    except FileNotFoundError:
        pass


async def chunks(path: Path, chunk_size: int) -> AsyncIterator[bytes]:
    """The held file in pieces, for the scanner."""
    handle = await asyncio.to_thread(open, path, "rb")
    try:
        while True:
            piece = await asyncio.to_thread(handle.read, chunk_size)
            if not piece:
                break
            yield piece
    finally:
        await asyncio.to_thread(handle.close)
