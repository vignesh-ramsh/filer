"""filer.storages
---------------
Named storages: several S3 buckets and Crate vaults, each called by its title (`contracts-vault`,
`launch-videos-bucket`), each with its own settings.

`FilerFile.storage` holds a storage's TITLE. This module turns a title into something that stores and reads bytes:

    provider = await storages.provider("contracts-vault")
    await provider.save_file(key, path, size=..., content_type=..., filename="VP.jpg")

What a title means:

  * `local` is built in: the folder from `filer_local_root`. It has no row and cannot be created, changed or deleted.
  * a row of the `FilerStorage` table (`s3` or `crate`) is a named storage with its own address, secrets, redirect
    rule and options. The secrets are NOT in the row: it holds the NAMES of secret settings
    (`arc settings set <name> <value> --secret`), read at the moment a call needs them.

A title can never be changed (files record it), and a storage that files still use cannot be deleted.

Every storage is kept in memory (`_storages`, an arc.inmemory.InMemoryCopy), so a download, an upload and every page
use it without a query. A write reads them again in the process that made it at once, and in every other process on
this server within about half a second (the `filer.storages.changed` broadcast); a change no hook saw is picked up
within a minute.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from typing import Any

import arc
from arc.inmemory import InMemoryCopy
from filer.providers import PROVIDERS, StorageConfig

LOCAL = "local"
KINDS = ("s3", "crate")
TITLE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$")
_logger = logging.getLogger("filer")

# A storage may name only secrets meant for it. Without this limit a Superuser could point a storage at an endpoint
# of their own and name `pgdb_dsn` (or any other secret) as its key: the key is sent to the endpoint, so the secret
# would leave the server. A storage's secrets are called `filer_<anything>` (`filer_contracts_key`).
SECRET_PREFIX = "filer_"
RESERVED_SECRETS = frozenset(
    {"filer_signing_secret"}
)  # the key that signs download links: never a storage's


def usable_secret(name: str) -> bool:
    return name.startswith(SECRET_PREFIX) and name not in RESERVED_SECRETS


# every option a storage may carry in its `options` column, and what it must look like
OPTION_TYPES: dict[str, type] = {
    "public_endpoint": str,
    "addressing_style": str,
    "checksum_mode": str,
    "send_acl": bool,
    "server_side_encryption": str,
    "sse_kms_key_id": str,
    "part_size_mb": int,
    "upload_concurrency": int,
    "connect_timeout_seconds": int,
    "read_timeout_seconds": int,
    "max_attempts": int,
}

_ROW_FIELDS = [
    "id",
    "title",
    "kind",
    "endpoint",
    "bucket",
    "region",
    "key_id_ref",
    "secret_ref",
    "redirect_always",
    "redirect_over_mb",
    "uploads_enabled",
    "options",
]


class UnknownStorage(LookupError):
    """No storage has this title."""


class BoundStorage:
    """One storage, ready to use: the implementation for its kind plus the settings of this storage. Does what a
    StorageProvider does (so the filer treats every storage alike) and also says what it is (`title`, `kind`)."""

    def __init__(self, title: str, kind: str, config: StorageConfig | None) -> None:
        self.title = title
        self.kind = kind
        self.config = config  # None for local disk, which has none

    @property
    def _impl(self) -> Any:
        # Looked up on every call, not kept: the registry may be replaced (tests do) and the kinds share one object
        return PROVIDERS[self.kind]

    @property
    def redirect_inline(self) -> bool:
        """Does this storage send images and PDFs shown inside a page straight to the browser too? Only one set to
        "always redirect" does: the page's policy then allows the storage's address (see `csp_sources`)."""
        return bool(self.config is not None and self.config.redirect_always)

    @property
    def uploads_enabled(self) -> bool:
        return True if self.config is None else self.config.uploads_enabled

    async def save(
        self, key: str, content: bytes, *, content_type: str, filename: str | None = None
    ) -> None:
        await self._impl.save(
            key, content, content_type=content_type, config=self.config, filename=filename
        )

    async def save_file(
        self,
        key: str,
        source: Any,
        *,
        size: int,
        content_type: str,
        move: bool = False,
        filename: str | None = None,
    ) -> None:
        await self._impl.save_file(
            key,
            source,
            size=size,
            content_type=content_type,
            move=move,
            config=self.config,
            filename=filename,
        )

    async def read(self, key: str) -> bytes:
        return await self._impl.read(key, config=self.config)

    def read_stream(self, key: str, chunk_size: int | None = None):
        return self._impl.read_stream(key, chunk_size, config=self.config)

    async def delete(self, key: str) -> None:
        await self._impl.delete(key, config=self.config)

    async def link_or_copy(self, existing_key: str, new_key: str) -> None:
        await self._impl.link_or_copy(existing_key, new_key)

    def path_of(self, key: str) -> Any:
        """The file on disk (local storage only)."""
        return self._impl.path_of(key)

    async def redirect_url(
        self,
        key: str,
        size: int,
        *,
        content_type: str,
        content_disposition: str,
        expires: int = 300,
    ) -> str | None:
        """A link that lets the browser fetch the file from the storage itself, or None: this storage sends files
        through ARC (local), or its redirect rule says not for this one."""
        if self.kind == LOCAL:
            return None
        return await self._impl.redirect_url(
            key,
            size,
            content_type=content_type,
            content_disposition=content_disposition,
            expires=expires,
            config=self.config,
        )

    async def check(self) -> dict:
        """Is the storage reachable with its credentials? Reads only: nothing is written. Returns `{"ok": ...,
        "detail": ...}`; never raises for a storage that is simply misconfigured or down."""
        started = time.monotonic()
        try:
            detail = await self._impl.check(config=self.config)
        except Exception as exc:  # noqa: BLE001 - whatever is wrong is the answer: it goes back to the person testing
            return {
                "ok": False,
                "detail": f"{type(exc).__name__}: {exc}",
                "ms": round((time.monotonic() - started) * 1000),
            }
        return {"ok": True, "detail": detail, "ms": round((time.monotonic() - started) * 1000)}


# --------------------------------------------------------------------------------------------------------------------
# The storages, in memory
# --------------------------------------------------------------------------------------------------------------------

CHANGED_EVENT = "filer.storages.changed"

#: A storage asked for by title that the copy does not have may have been made a moment ago in another process: the
#: copy is read again before saying there is none, unless it was read less than this long ago.
_MISS_REREAD_SECONDS = 1.0

#: How long the first page served by a process may wait for the first read of the storages (see csp_sources).
_CSP_COLD_WAIT_SECONDS = 0.5


@dataclass(frozen=True)
class _Storages:
    configs: dict[str, StorageConfig]  # title -> config
    csp: dict[str, list[str]]  # what csp_sources() gives, worked out once per read


async def _read_all() -> _Storages:
    rows = await arc.relay.list("filerstorage", fields=_ROW_FIELDS, limit=None)
    configs: dict[str, StorageConfig] = {}
    for row in rows:
        try:
            configs[row["title"]] = config_from_row(row)
        except Exception as exc:  # noqa: BLE001 - one bad row must not keep every other storage from loading
            _logger.warning("filer: storage %r can't be read and is left out (%s: %s)", row.get("title"), type(exc).__name__, exc)
    arc.guard.allow("filer", [address for config in configs.values() for address in addresses(config)])
    origins = sorted({o for config in configs.values() if config.redirect_always for o in redirect_origins(config)})
    csp = {"img-src": origins, "frame-src": origins, "media-src": origins} if origins else {}
    return _Storages(configs, csp)


#: Every named storage, in memory: an upload, a download and every page read them here, never the database. A write
#: (the FilerStorage hook, the admin API) calls invalidate(), which reads them again in this process and tells the
#: others; and they are read again in the background once a minute old, for a change no hook saw.
_storages = InMemoryCopy("filer storages", _read_all, changed_event=CHANGED_EVENT)


def invalidate(title: str | None = None, *, broadcast: bool = True) -> None:
    """A storage was written (`title` says which; every storage is read again either way). In this process the next
    upload or download waits for that read; pages use what was read last until it is in. With `broadcast`, every
    other process on this server reads them again too, within about half a second."""
    _storages.changed(broadcast=broadcast)


def config_from_row(row: dict) -> StorageConfig:
    options = row.get("options")
    if isinstance(options, str):  # a JSON column may come back as text
        import json

        options = json.loads(options) if options else None
    return StorageConfig(
        title=row["title"],
        kind=row["kind"],
        endpoint=row.get("endpoint") or "",
        bucket=row.get("bucket") or "",
        region=row.get("region") or "",
        key_id_ref=row.get("key_id_ref") or "",
        secret_ref=row.get("secret_ref") or "",
        redirect_always=bool(row.get("redirect_always")),
        redirect_over_mb=int(row.get("redirect_over_mb") or 0),
        uploads_enabled=row.get("uploads_enabled") is not False,
        options=options if isinstance(options, dict) else None,
    )


async def _row_config(title: str) -> StorageConfig | None:
    config = (await _storages.get()).configs.get(title)
    if config is None:  # maybe made a moment ago in another process: look again (at most once a second) before saying no
        config = (await _storages.get_fresh(_MISS_REREAD_SECONDS)).configs.get(title)
    return config


async def provider(title: str) -> BoundStorage:
    """The storage called `title`. Raises UnknownStorage when there is none."""
    if title == LOCAL:
        return BoundStorage(LOCAL, LOCAL, None)
    config = await _row_config(title)
    if config is not None:
        return BoundStorage(title, config.kind, config)
    raise UnknownStorage(title)


async def upload_target(title: str) -> BoundStorage:
    """The storage to put a NEW file in: it must exist and have uploads switched on. Refuses with a clear message
    (400) otherwise, before anything is stored."""
    try:
        storage = await provider(title)
    except UnknownStorage:
        arc.relay.throw(f"Unknown storage '{title}'.", code="unknown_storage")
    if not storage.uploads_enabled:
        arc.relay.throw(
            f"Storage '{title}' is not taking new uploads.", code="storage_uploads_stopped"
        )
    return storage


# --------------------------------------------------------------------------------------------------------------------
# Checking what a person typed
# --------------------------------------------------------------------------------------------------------------------


def clean(values: dict, old: dict | None) -> dict:
    """The row to write: `values` laid over `old`, checked. Raises ValueError with a sentence a person can act on.
    The title and the kind are fixed once the row exists."""
    merged = {**(old or {}), **{k: v for k, v in values.items() if k in _ROW_FIELDS and k != "id"}}
    title = str(merged.get("title") or "").strip()
    kind = str(merged.get("kind") or "").strip()
    if old is not None:
        if title != old["title"] or kind != old["kind"]:
            raise ValueError(
                "The title and the type of a storage can't be changed: files record the title."
            )
    else:
        if title == LOCAL:
            raise ValueError("'local' is the built-in storage and can't be created.")
        if not TITLE_RE.match(title):
            raise ValueError(
                "The title must be 2 to 40 characters: lowercase letters, numbers and dashes, "
                "starting and ending with a letter or number (for example contracts-vault)."
            )
    if kind not in KINDS:
        raise ValueError(f"The type must be one of {', '.join(KINDS)}.")

    out: dict[str, Any] = {"title": title, "kind": kind}
    for name in ("endpoint", "bucket", "region", "key_id_ref", "secret_ref"):
        out[name] = str(merged.get(name) or "").strip()
    endpoint = out["endpoint"]
    if endpoint and not re.match(r"^https?://[^\s/]+(:\d+)?(/\S*)?$", endpoint):
        raise ValueError(
            "The endpoint must start with http:// or https://, for example http://127.0.0.1:8080."
        )
    if kind == "s3" and not out["bucket"]:
        raise ValueError("An S3 storage needs a bucket.")
    if kind == "crate" and not endpoint:
        raise ValueError("A Crate storage needs an endpoint, for example http://127.0.0.1:8080.")
    if kind == "crate" and (out["bucket"] or out["region"] or out["key_id_ref"]):
        raise ValueError("A Crate storage has an endpoint and an API key only.")
    for name in ("key_id_ref", "secret_ref"):
        ref = out[name]
        if ref and not usable_secret(ref):
            raise ValueError(
                f"A storage's secret must be named {SECRET_PREFIX}<something>, for example {SECRET_PREFIX}contracts_key."
            )
        if ref and not arc.settings.is_secret(ref):
            raise ValueError(
                f"'{ref}' is not a secret key. Create it first: arc settings set {ref} <value> --secret"
            )
    if kind == "s3" and bool(out["key_id_ref"]) != bool(out["secret_ref"]):
        raise ValueError(
            "An S3 storage needs both an access key and a secret key, or neither (to use the server's own)."
        )
    if kind == "crate" and not out["secret_ref"]:
        raise ValueError("A Crate storage needs an API key (pick a secret key).")

    out["redirect_always"] = bool(merged.get("redirect_always"))
    try:
        out["redirect_over_mb"] = int(merged.get("redirect_over_mb") or 0)
    except (TypeError, ValueError):
        raise ValueError("'Redirect files over (MB)' must be a whole number.") from None
    if out["redirect_over_mb"] < 0:
        raise ValueError("'Redirect files over (MB)' can't be negative (0 means never).")
    out["uploads_enabled"] = merged.get("uploads_enabled") is not False

    options = merged.get("options")
    if options in (None, "", {}):
        out["options"] = None
    else:
        if not isinstance(options, dict):
            raise ValueError("'options' must be a set of name and value pairs.")
        for name, value in options.items():
            wanted = OPTION_TYPES.get(name)
            if wanted is None:
                raise ValueError(
                    f"Unknown option '{name}'. Known: {', '.join(sorted(OPTION_TYPES))}."
                )
            if (
                wanted is bool
                and not isinstance(value, bool)
                or wanted is not bool
                and not isinstance(value, wanted)
            ):
                raise ValueError(f"Option '{name}' must be a {wanted.__name__}.")
        out["options"] = options
    return out


# --------------------------------------------------------------------------------------------------------------------
# Listing, with what each one holds
# --------------------------------------------------------------------------------------------------------------------


async def usage() -> dict[str, dict]:
    """Files and bytes per storage title (files not marked deleted)."""
    rows = await arc.relay.sql(
        'SELECT storage, COUNT(*) AS files, COALESCE(SUM(size_bytes), 0) AS bytes FROM "filerfile" '
        "WHERE status <> 'deleted' GROUP BY storage"
    )
    return {r["storage"]: {"files": int(r["files"]), "bytes": int(r["bytes"])} for r in rows}


def _public(config: StorageConfig, *, built_in: bool) -> dict:
    return {
        "title": config.title,
        "kind": config.kind,
        "endpoint": config.endpoint,
        "bucket": config.bucket,
        "region": config.region,
        "key_id_ref": config.key_id_ref,
        "secret_ref": config.secret_ref,
        "redirect_always": config.redirect_always,
        "redirect_over_mb": config.redirect_over_mb,
        "uploads_enabled": config.uploads_enabled,
        "options": config.options or {},
        "built_in": built_in,
    }


async def list_storages() -> list[dict]:
    """Every storage: `local` and the saved ones, each with the number of files and bytes it holds."""
    rows = await arc.relay.list("filerstorage", fields=_ROW_FIELDS, order_by=["title"], limit=None)
    held = await usage()
    out = [
        {
            **_public(StorageConfig(title=LOCAL, kind=LOCAL), built_in=True),
            "endpoint": "",
            "options": {},
        }
    ]
    out += [_public(config_from_row(r), built_in=False) for r in rows]
    for entry in out:
        entry.update(held.get(entry["title"], {"files": 0, "bytes": 0}))
    return out


def secret_key_names() -> list[str]:
    """The NAMES of the secret settings a storage may point at (`filer_*`, not the link-signing key). Never a value."""
    return sorted(
        key
        for key, info in arc.settings.list_all().items()
        if info["kind"] == "secret" and usable_secret(key)
    )


# --------------------------------------------------------------------------------------------------------------------
# The page policy: where a redirected image, PDF or video may come from
# --------------------------------------------------------------------------------------------------------------------

def _origin_of(url: str) -> str | None:
    """`scheme://host[:port]` of an http(s) address, nothing else (no user name, path or query), or None."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(url.strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host:
        return None
    host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def redirect_origins(config: StorageConfig) -> list[str]:
    """The addresses a browser is sent to for a file of this storage: its `public_endpoint` option, else its
    endpoint, else (Amazon S3, no endpoint) Amazon's own hosts for its bucket and region."""
    public = str(config.option("public_endpoint", "") or config.endpoint or "")
    if public:
        origin = _origin_of(public)
        return [origin] if origin else []
    if config.kind == "s3":
        if not config.region:
            return ["https://*.amazonaws.com"]
        return [f"https://{config.bucket}.s3.{config.region}.amazonaws.com", f"https://s3.{config.region}.amazonaws.com"]
    return []


def addresses(config: StorageConfig) -> list[str]:
    """What ARC itself connects to for this storage, for the connection guard (arc.guard): it may well be inside."""
    if config.endpoint:
        return [config.endpoint]
    found = [origin for origin in redirect_origins(config) if "*" not in origin]  # Amazon, maybe over a private link
    if not config.secret_ref:
        # No keys: boto3 asks the server (EC2, then ECS and EKS) for its own, at these fixed addresses.
        found += ["http://169.254.169.254", "http://169.254.170.2", "http://169.254.170.23"]
    return found


async def csp_sources() -> dict[str, list[str]]:
    """What the gateway adds to the page policy (`gateway.add_csp_extra`): the addresses of every storage set to
    "always redirect", for images, frames (a PDF) and media. Nothing for a storage that does not redirect inline
    files, so the policy stays as strict as it was.

    Asked on every response, so it never waits for the database: it gives the storages read last, even while they
    are being read again after a change. Only the first page a process serves may wait, at most
    _CSP_COLD_WAIT_SECONDS, for the first read; if that isn't in by then (the database is down), the page gets the
    strict policy, which allows no extra address."""
    loaded = await _storages.get(wait=False, cold_wait=_CSP_COLD_WAIT_SECONDS)
    return loaded.csp if loaded is not None else {}
