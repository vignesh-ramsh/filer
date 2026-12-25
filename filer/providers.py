"""filer.providers
-------------------
Storage backends, one `Protocol` implementation per provider — the same
shape mail/mail/providers.py already uses for pluggable SMTP backends.
`PROVIDERS` is a plain dict registry keyed by `FilerFile.storage`; adding a
new backend is "write the class, add it here, add the option string to
FilerFile.json's `storage` SELECT" — no other file needs to change.

Every blocking call (disk I/O, boto3) is wrapped in `asyncio.to_thread` —
this codebase's established convention for blocking I/O (mail's own
attachment reads) rather than adding an async-native dependency
(aiofiles/aioboto3) nothing else here uses.

One rule goes with that: SETTINGS ARE READ BEFORE THE THREAD HOP, never inside
the function handed to `to_thread`. The settings store keeps a single SQLite
connection for the whole process, which two threads must not use at once (eight
threads reading settings together built different S3 clients in a test), so
each method reads what it needs on the event loop and passes it in.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import io
import json
import os
import shutil
import threading
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

import arc
from arc import permissions

# Literal key, not imported from filer/__init__.py (this stays a leaf module, see LocalProvider._root).
STREAM_CHUNK_KB_KEY = "filer_stream_chunk_kb"
DEFAULT_STREAM_CHUNK_KB = 256
_MIN_STREAM_CHUNK_KB = 16
_MAX_STREAM_CHUNK_KB = 4096


def stream_chunk_bytes() -> int:
    """How much of a file one read of `read_stream` returns: `filer_stream_chunk_kb` (default 256), kept
    between 16 KB and 4 MB; anything unusable (not a number, 0 or less) means the default. Every chunk is one
    thread hop, so a small one costs CPU when many downloads run at once: reading a 256 MB file in 64 KB chunks
    measured 809 MB/s over 4,096 hops, 256 KB chunks 2,383 MB/s."""
    try:
        kb = int(arc.settings.get(STREAM_CHUNK_KB_KEY) or 0)
    except (TypeError, ValueError):
        kb = 0
    if kb <= 0:
        kb = DEFAULT_STREAM_CHUNK_KB
    return min(max(kb, _MIN_STREAM_CHUNK_KB), _MAX_STREAM_CHUNK_KB) * 1024


@dataclass(frozen=True)
class StorageConfig:
    """One named storage (a `FilerStorage` row), as the providers need it. Secrets are never held here:
    `key_id_ref` and `secret_ref` are the NAMES of secret settings, read (revealed) at the moment a call needs
    them. The local storage has no config (its folder is `filer_local_root`)."""

    title: str
    kind: str  # "s3" or "crate"
    endpoint: str = ""
    bucket: str = ""
    region: str = ""
    key_id_ref: str = ""
    secret_ref: str = ""
    redirect_always: bool = False
    redirect_over_mb: int = 0
    uploads_enabled: bool = True
    options: Any = None  # a dict of tuning values (see S3Settings.read / CrateSettings.read), or None

    def option(self, name: str, default: Any = None) -> Any:
        options = self.options if isinstance(self.options, dict) else {}
        value = options.get(name)
        return default if value in (None, "") else value


def _secret_value(ref: str) -> str | None:
    """The value of the secret setting called `ref`, or None when it is not set."""
    return arc.settings.get(ref, reveal=True) if ref else None


class StorageProvider(Protocol):
    """What every kind of storage does. `config` is the named storage a call is for (None only for local disk, which has none);
    `filename` is the user's original file name, which a storage may keep next to the bytes (Crate does)."""

    async def save(
        self, key: str, content: bytes, *, content_type: str, config: StorageConfig | None = None, filename: str | None = None
    ) -> None: ...
    async def save_file(
        self,
        key: str,
        source: Path,
        *,
        size: int,
        content_type: str,
        move: bool = False,
        config: StorageConfig | None = None,
        filename: str | None = None,
    ) -> None: ...
    async def read(self, key: str, config: StorageConfig | None = None) -> bytes: ...
    async def read_stream(
        self, key: str, chunk_size: int | None = None, config: StorageConfig | None = None
    ) -> AsyncIterator[bytes]: ...
    async def delete(self, key: str, config: StorageConfig | None = None) -> None: ...
    async def link_or_copy(self, existing_key: str, new_key: str) -> None: ...


def _copy_closed(source: Path, dst: Path) -> None:
    """Copy `source` to `dst` created 0640 from the first byte, flushed to disk before it is called stored."""
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, permissions.SHARED_FILE_MODE)
    with os.fdopen(fd, "wb") as target, open(source, "rb") as origin:
        shutil.copyfileobj(origin, target, 1024 * 1024)
        target.flush()
        os.fsync(target.fileno())


class PathEscapeError(RuntimeError):
    """A resolved local path fell outside the configured storage root —
    should be unreachable given `storage_key` is always server-generated
    (never derived from user input), but checked on every read/write
    anyway as defense in depth, not the only defense."""


class LocalProvider:
    """Root: `find_project_root() / "files"` by default, overridable via
    the `filer_local_root` setting — read fresh on every call rather than
    cached at construction time, since this object is a long-lived
    module-level singleton (`PROVIDERS["local"]`) constructed before
    settings are necessarily readable, and a setting change should take
    effect without a process restart."""

    def _root(self) -> Path:
        from arc.runtime import find_project_root

        # Literal key, not imported from filer/__init__.py — providers.py
        # stays a leaf module with no import back into the package's own
        # __init__ (mail/providers.py follows the identical direction).
        override = arc.settings.get("filer_local_root")
        root = Path(override) if override else find_project_root() / "files"
        return root.resolve()

    def _resolve(self, key: str, root: Path | None = None) -> Path:
        """The absolute path of `key` under the storage root. Pass `root` (read with `_root()` on the event
        loop) when calling from a worker thread: `_root()` reads a setting, which a thread must not do."""
        root = root if root is not None else self._root()
        path = (root / key).resolve()
        if path != root and root not in path.parents:
            raise PathEscapeError(f"storage_key {key!r} resolves outside the storage root {root}")
        return path

    def path_of(self, key: str) -> Path:
        """The file `key` is stored in, for a caller that hands it to the server to send (gateway FileResponse).
        Reads a setting: call it on the event loop."""
        return self._resolve(key)

    def _make_dirs(self, directory: Path, root: Path | None = None) -> None:
        """Create `directory` and every missing folder above it (down from the storage root) closed to
        other users - 0750 - instead of the umask default, which on a typical machine is 0775. `root` as in
        `_resolve`."""
        current = root if root is not None else self._root()
        permissions.create_private_dir(current, permissions.SHARED_DIR_MODE)
        for part in directory.relative_to(current).parts:
            current = current / part
            permissions.create_private_dir(current, permissions.SHARED_DIR_MODE)

    async def save(self, key: str, content: bytes, *, content_type: str, config=None, filename=None) -> None:
        root = self._root()  # a setting: read here on the event loop, not in the thread below

        def _do() -> None:
            path = self._resolve(key, root)
            self._make_dirs(path.parent, root)
            # created 0640 from the first byte, never written at the default mode and tightened later
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, permissions.SHARED_FILE_MODE)
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)

        await asyncio.to_thread(_do)

    async def save_file(
        self, key: str, source: Path, *, size: int, content_type: str, move: bool = False, config=None, filename=None
    ) -> None:
        """Keep the file at `source` under `key`, without reading it into memory. `move=True` hands the source
        over: it is renamed into place (instant, nothing copied) when it is on the same filesystem as the
        storage root, and copied then removed when it is not. The stored file is created closed to other users
        (0640) either way. `size` and `content_type` are part of the provider contract (S3 uses them); a local
        file needs neither."""
        root = self._root()  # a setting: read here on the event loop, not in the thread below

        def _do() -> None:
            dst = self._resolve(key, root)
            self._make_dirs(dst.parent, root)
            if not move:
                _copy_closed(source, dst)
                return
            try:
                os.replace(source, dst)  # the spool is 0600: tighter than the stored mode, so never exposed
            except OSError as exc:
                if exc.errno != errno.EXDEV:
                    raise
                _copy_closed(source, dst)  # another filesystem: copy, then the source is no longer needed
                source.unlink(missing_ok=True)
                return
            os.chmod(dst, permissions.SHARED_FILE_MODE)

        await asyncio.to_thread(_do)

    async def read(self, key: str, config=None) -> bytes:
        return await asyncio.to_thread(self._resolve(key).read_bytes)

    async def read_stream(self, key: str, chunk_size: int | None = None, config=None) -> AsyncIterator[bytes]:
        chunk_size = chunk_size or stream_chunk_bytes()
        path = self._resolve(key)

        def _open():
            return open(path, "rb")

        f = await asyncio.to_thread(_open)
        try:
            while True:
                chunk = await asyncio.to_thread(f.read, chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            await asyncio.to_thread(f.close)

    async def delete(self, key: str, config=None) -> None:
        root = self._root()

        def _do() -> None:
            path = self._resolve(key, root)
            path.unlink(missing_ok=True)

        await asyncio.to_thread(_do)

    async def check(self, config=None) -> str:
        """Is the folder there and writable? (A settings read: on the event loop.)"""
        root = self._root()
        if not root.is_dir() or not os.access(root, os.W_OK):
            raise RuntimeError(f"{root} is not a writable folder")
        return f"{root} is writable"

    async def link_or_copy(self, existing_key: str, new_key: str) -> None:
        root = self._root()  # once for the whole call: source, destination and folders share one root

        def _do() -> None:
            src = self._resolve(existing_key, root)
            dst = self._resolve(new_key, root)
            self._make_dirs(dst.parent, root)
            try:
                os.link(src, dst)  # hardlink: same inode (so the same closed mode), new directory entry
            except OSError:
                shutil.copyfile(src, dst)  # cross-device, unsupported FS, etc.
                os.chmod(dst, permissions.SHARED_FILE_MODE)

        await asyncio.to_thread(_do)


_S3_ADDRESSING_STYLES = ("auto", "path", "virtual")
_S3_CHECKSUM_MODES = ("auto", "when_supported", "when_required")
_MIN_S3_PART_MB = 5  # S3's own minimum size of every part but the last
_MAX_S3_PART_MB = 512
_MAX_S3_CONCURRENCY = 32


def _choice(key: str, allowed: tuple[str, ...], default: str) -> str:
    value = str(arc.settings.get(key) or default).strip().lower()
    if value not in allowed:
        raise RuntimeError(f"'{key}' is set to {value!r} - it must be one of {list(allowed)}.")
    return value


def _bounded(key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(arc.settings.get(key) or 0)
    except (TypeError, ValueError):
        value = 0
    return min(max(value, low), high) if value > 0 else default


@dataclass(frozen=True)
class S3Settings:
    """Every S3 setting a call needs, as the settings hold them NOW. Read on the event loop (`S3Settings.read`)
    before a blocking call is handed to a worker thread: the settings store keeps one SQLite connection for the
    whole process, which several threads must not use at once (eight threads reading them at the same time
    built different clients, with garbled credentials, in a test)."""

    region: Any = None
    endpoint_url: Any = None
    access_key_id: Any = None
    secret_access_key: Any = None
    addressing_style: str = "auto"
    checksum_mode: str = "auto"
    connect_timeout: int = 10
    read_timeout: int = 60
    max_attempts: int = 5
    # what an upload sends: not part of the client, so changing one does not build a new client
    send_acl: bool = True
    sse: str = ""
    sse_kms_key_id: str = ""
    part_size_mb: int = 8
    concurrency: int = 4
    # downloads: a big file is sent by redirecting the browser to S3 itself (see S3Provider.redirect_url)
    redirect_over_mb: int = 0
    public_endpoint_url: str = ""
    redirect_always: bool = False

    @classmethod
    def read(cls, config: StorageConfig | None) -> S3Settings:
        """The settings for the S3 storage `config`: its own connection details laid over the global filer_s3_*
        tuning values, which are the defaults for every S3 storage."""
        if config is None:
            raise RuntimeError("an S3 call needs the storage it is for")
        return cls._read_global().for_storage(config)

    def for_storage(self, config: StorageConfig) -> S3Settings:
        """These settings with everything a named storage sets itself laid over them: its address, region, the two
        secrets it names, its redirect rule, and any tuning value in its `options`. What it leaves out stays as the
        global setting has it."""
        if config.kind != "s3":
            raise RuntimeError(f"storage {config.title!r} is a {config.kind} storage, not S3")
        return replace(
            self,
            region=config.region or None,
            endpoint_url=config.endpoint or None,
            access_key_id=_secret_value(config.key_id_ref),
            secret_access_key=_secret_value(config.secret_ref),
            redirect_over_mb=max(0, int(config.redirect_over_mb or 0)),
            redirect_always=bool(config.redirect_always),
            public_endpoint_url=str(config.option("public_endpoint", "")).strip(),
            addressing_style=str(config.option("addressing_style", self.addressing_style)),
            checksum_mode=str(config.option("checksum_mode", self.checksum_mode)),
            send_acl=bool(config.option("send_acl", self.send_acl)),
            sse=str(config.option("server_side_encryption", self.sse)),
            sse_kms_key_id=str(config.option("sse_kms_key_id", self.sse_kms_key_id)),
            part_size_mb=int(config.option("part_size_mb", self.part_size_mb)),
            concurrency=int(config.option("upload_concurrency", self.concurrency)),
            connect_timeout=int(config.option("connect_timeout_seconds", self.connect_timeout)),
            read_timeout=int(config.option("read_timeout_seconds", self.read_timeout)),
            max_attempts=int(config.option("max_attempts", self.max_attempts)),
        )

    @classmethod
    def _read_global(cls) -> S3Settings:
        """The tuning defaults (addressing, checksums, ACL, encryption, part size, timeouts...) from the settings.
        Nothing about WHERE the bucket is: that is the storage's own."""
        sse = str(arc.settings.get("filer_s3_server_side_encryption") or "").strip()
        if sse not in ("", "AES256", "aws:kms"):
            raise RuntimeError(
                f"'filer_s3_server_side_encryption' is set to {sse!r} - it must be empty, AES256 or aws:kms."
            )
        return cls(
            addressing_style=_choice("filer_s3_addressing_style", _S3_ADDRESSING_STYLES, "auto"),
            checksum_mode=_choice("filer_s3_checksum_mode", _S3_CHECKSUM_MODES, "auto"),
            connect_timeout=_bounded("filer_s3_connect_timeout_seconds", 10, 1, 600),
            read_timeout=_bounded("filer_s3_read_timeout_seconds", 60, 1, 3600),
            max_attempts=_bounded("filer_s3_max_attempts", 5, 1, 20),
            send_acl=bool(arc.settings.get("filer_s3_send_acl")),
            sse=sse,
            sse_kms_key_id=str(arc.settings.get("filer_s3_sse_kms_key_id") or "").strip(),
            part_size_mb=_bounded("filer_s3_part_size_mb", 8, _MIN_S3_PART_MB, _MAX_S3_PART_MB),
            concurrency=_bounded("filer_s3_upload_concurrency", 4, 1, _MAX_S3_CONCURRENCY),
        )

    def client_fingerprint(self) -> str:
        """A hash of what the client is built from, so the secret itself is never a dictionary key."""
        values = (
            self.region, self.endpoint_url, self.access_key_id, self.secret_access_key, self.addressing_style,
            self.checksum_mode, self.connect_timeout, self.read_timeout, self.max_attempts, self.concurrency,
        )
        return hashlib.sha256("\x00".join(str(v) for v in values).encode()).hexdigest()

    def extra_args(self, content_type: str) -> dict[str, str]:
        """What an upload tells S3 about the object. `ACL` only when the service takes one (Cloudflare R2 and
        Backblaze B2 refuse it: turn `filer_s3_send_acl` off and keep the bucket private)."""
        extra = {"ContentType": content_type}
        if self.send_acl:
            extra["ACL"] = "private"
        if self.sse:
            extra["ServerSideEncryption"] = self.sse
            if self.sse == "aws:kms" and self.sse_kms_key_id:
                extra["SSEKMSKeyId"] = self.sse_kms_key_id
        return extra


def _botocore_config(values: S3Settings) -> Any:
    from botocore.config import Config

    options: dict[str, Any] = {
        "signature_version": "s3v4",
        "connect_timeout": values.connect_timeout,
        "read_timeout": values.read_timeout,
        "retries": {"max_attempts": values.max_attempts, "mode": "standard"},
        "max_pool_connections": max(10, values.concurrency + 4),  # the default 10 starves a wide upload
    }
    if values.addressing_style in ("path", "virtual"):
        options["s3"] = {"addressing_style": values.addressing_style}
    mode = values.checksum_mode
    if mode == "auto":
        # botocore 1.36+ adds a CRC32 checksum to every upload by default. Amazon S3 takes it; many other
        # S3-compatible services (older MinIO and Ceph, some Backblaze and Wasabi setups) reject it.
        mode = "when_required" if values.endpoint_url else "when_supported"
    if mode == "when_required":
        options["request_checksum_calculation"] = "when_required"
        options["response_checksum_validation"] = "when_required"
    try:
        return Config(**options)
    except TypeError:
        # a botocore older than 1.36 never added those checksums: there is nothing to switch off
        options.pop("request_checksum_calculation", None)
        options.pop("response_checksum_validation", None)
        return Config(**options)


def _is_missing_object(exc: Exception) -> bool:
    response = getattr(exc, "response", None) or {}
    code = str(response.get("Error", {}).get("Code", ""))
    return code in ("NoSuchKey", "404", "NotFound")


_CLIENT_POOL_SIZE = 16


class S3Provider:
    """Every object is uploaded with a PRIVATE ACL (unless the service refuses ACLs: `filer_s3_send_acl`),
    unconditionally - `FilerFile.private` is an ARC-layer decision (enforced by the serve endpoint), never
    delegated to the bucket. Dedup is a local-only mechanism in v1 (see docs/filer-attachment-storage-proposal.md
    §3) - `link_or_copy` here always raises so `upload()` never attempts it for S3-backed files; a miss just
    means a fresh byte upload.

    Big files go up as an S3 multipart upload straight from the file on disk (`save_file`): memory is a few
    buffers of one part each, whatever the size, and a failed upload aborts its parts so none is left billing."""

    def __init__(self) -> None:
        # One client for the current S3 settings (building one costs 12.5 ms the first time and 2.8 ms
        # warm, on every upload, download, delete and scan, and a boto3 client is safe to share between
        # threads). The settings are read on every call, as before, so a changed setting builds a new
        # client at once and the old one is dropped. Keyed by a hash of the values, so the secret itself
        # is never a dictionary key; the lock is because creating clients from several threads at once
        # (boto3's default session) is not safe.
        self._client_lock = threading.Lock()
        self._cached_client: tuple[str, Any] | None = None
        # The client that signs download links when browsers reach S3 at another address than this server does.
        self._cached_signing_client: tuple[str, Any] | None = None
        # Every client in use, by slot and settings hash: several named storages take turns without rebuilding.
        self._pool: dict[str, Any] = {}

    def _s3_settings(self, config: StorageConfig | None = None) -> S3Settings:
        """The S3 settings as they are NOW (for the named storage `config`, or the global ones): read on the event
        loop, before a blocking call goes to a thread."""
        return S3Settings.read(config)

    def _client(self, values: S3Settings | None = None) -> Any:
        """The client for `values` (read from the settings when not given: only do that on the event loop)."""
        values = values if values is not None else self._s3_settings()
        return self._cached(values, "_cached_client")

    def _cached(self, values: S3Settings, slot: str) -> Any:
        fingerprint = values.client_fingerprint()
        pool_key = f"{slot}:{fingerprint}"
        client = self._pool.get(pool_key)
        if client is None:
            with self._client_lock:
                client = self._pool.get(pool_key)
                if client is None:
                    import boto3

                    client = boto3.client(
                        "s3",
                        region_name=values.region,
                        endpoint_url=values.endpoint_url,
                        aws_access_key_id=values.access_key_id,
                        aws_secret_access_key=values.secret_access_key,
                        config=_botocore_config(values),
                    )
                    if len(self._pool) >= _CLIENT_POOL_SIZE:
                        self._pool.pop(next(iter(self._pool)))  # the oldest: a changed setting leaves one behind
                    self._pool[pool_key] = client
        setattr(self, slot, (fingerprint, client))  # the most recent one, for whoever looks (the tests do)
        return client

    def _bucket(self, config: StorageConfig | None = None) -> str:
        if config is None or not config.bucket:
            raise RuntimeError(f"storage {config.title if config else '?'!r} has no bucket set")
        return config.bucket

    async def save(self, key: str, content: bytes, *, content_type: str, config=None, filename=None) -> None:
        s3, bucket = self._s3_settings(config), self._bucket(config)

        def _do() -> None:
            self._client(s3).put_object(Bucket=bucket, Key=key, Body=content, **s3.extra_args(content_type))

        await asyncio.to_thread(_do)

    async def save_file(
        self, key: str, source: Path, *, size: int, content_type: str, move: bool = False, config=None, filename=None
    ) -> None:
        """Upload the file at `source` (S3 never takes it over: `move` makes no difference here). A file below
        one part goes up in a single request; a bigger one as a multipart upload, `filer_s3_upload_concurrency`
        parts at a time, each read from the disk when it is sent."""
        s3, bucket = self._s3_settings(config), self._bucket(config)

        def _do() -> None:
            from boto3.s3.transfer import TransferConfig

            part = s3.part_size_mb * 1024 * 1024
            config = TransferConfig(
                multipart_threshold=part,
                multipart_chunksize=part,
                max_concurrency=s3.concurrency,
                use_threads=s3.concurrency > 1,
            )
            self._client(s3).upload_file(
                Filename=str(source), Bucket=bucket, Key=key, ExtraArgs=s3.extra_args(content_type), Config=config
            )

        await asyncio.to_thread(_do)

    async def redirect_url(
        self,
        key: str,
        size: int,
        *,
        content_type: str,
        content_disposition: str,
        expires: int = 300,
        config=None,
    ) -> str | None:
        """A short-lived link that lets the BROWSER download the object from S3 itself, or None when this file
        should be sent through the server instead.

        Sending a big object through the worker costs memory: the server queues the chunks as fast as S3 supplies
        them, whatever pace the client reads at (a slow client on a 1 GiB file held about 1 GiB in the worker; see
        gateway.request.FileResponse). A redirect moves the bytes off the worker altogether. It applies when:

          * the storage's `redirect_always` is on, or its `redirect_over_mb` is above 0 and the object is bigger (smaller files
            keep streaming, so what a browser sees only changes for big downloads);
          * the address in the link is one a browser can reach: Amazon S3 (the storage has no endpoint), or a
            service whose browser-facing address is given in the storage's `public_endpoint` option. A custom endpoint
            alone is usually an internal address (a container name, a private IP), so it is never used in a link.

        The link carries the object's content type and the Content-Disposition the server would have sent, valid for
        `expires` seconds. The caller has already checked who may download the file."""
        s3 = self._s3_settings(config)  # a setting: read here on the event loop, not in the thread below
        # `redirect_always` (a named storage's own switch) sends every download; otherwise only a big file goes
        if not s3.redirect_always and (s3.redirect_over_mb <= 0 or size <= s3.redirect_over_mb * 1024 * 1024):
            return None
        if s3.endpoint_url and not s3.public_endpoint_url:
            return None
        bucket = self._bucket(config)
        signing = replace(s3, endpoint_url=s3.public_endpoint_url) if s3.endpoint_url else s3

        def _do() -> str:
            # Signing needs no request to S3 (but may resolve credentials, which can), so it stays off the loop.
            client = self._cached(signing, "_cached_signing_client" if s3.endpoint_url else "_cached_client")
            return client.generate_presigned_url(
                "get_object",
                Params={
                    "Bucket": bucket,
                    "Key": key,
                    "ResponseContentType": content_type,
                    "ResponseContentDisposition": content_disposition,
                },
                ExpiresIn=expires,
            )

        return await asyncio.to_thread(_do)

    async def read(self, key: str, config=None) -> bytes:
        s3, bucket = self._s3_settings(config), self._bucket(config)

        def _do() -> bytes:
            return self._get(s3, bucket, key)["Body"].read()

        return await asyncio.to_thread(_do)

    def _get(self, s3: S3Settings, bucket: str, key: str) -> Any:
        """get_object, with a missing object reported the way the local provider reports it."""
        try:
            return self._client(s3).get_object(Bucket=bucket, Key=key)
        except Exception as exc:  # noqa: BLE001 - botocore's ClientError, recognised by its error code
            if _is_missing_object(exc):
                raise FileNotFoundError(key) from exc
            raise

    async def read_stream(self, key: str, chunk_size: int | None = None, config=None) -> AsyncIterator[bytes]:
        chunk_size = chunk_size or stream_chunk_bytes()
        s3, bucket = self._s3_settings(config), self._bucket(config)

        def _open():
            return self._get(s3, bucket, key)["Body"]

        body = await asyncio.to_thread(_open)
        try:
            while True:
                chunk = await asyncio.to_thread(body.read, chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            await asyncio.to_thread(body.close)

    async def delete(self, key: str, config=None) -> None:
        s3, bucket = self._s3_settings(config), self._bucket(config)

        def _do() -> None:
            self._client(s3).delete_object(Bucket=bucket, Key=key)

        await asyncio.to_thread(_do)

    async def check(self, config=None) -> str:
        """Can ARC reach the bucket with these credentials? Reads only: the bucket is looked up, nothing is written."""
        s3, bucket = self._s3_settings(config), self._bucket(config)

        def _do() -> str:
            self._client(s3).head_bucket(Bucket=bucket)
            return f"bucket {bucket} is reachable"

        return await asyncio.to_thread(_do)

    async def link_or_copy(self, existing_key: str, new_key: str) -> None:
        raise NotImplementedError(
            "S3 dedup is a v1 non-goal — see docs/filer-attachment-storage-proposal.md §3"
        )


# --- Crate -------------------------------------------------------------------------------------------------------
# A separate file server (github.com/vignesh-ramsh/crate): it has its OWN HTTP API, not S3's, so it needs its own
# provider. The API this talks to (docs/API.md in that repo):
#   POST   /v1/files                 multipart: path, private, id, file          -> 201 file object
#   POST   /v1/files/link/{id}       JSON {original, ttl_secs, disposition}      -> 200 {"url": ...}
#   GET    <url from link>           no key; the bytes
#   DELETE /v1/files/{id}            204, or 404 when it is not there (a SOFT delete: see CrateProvider)
# `{id}` is the caller's own id, matched exactly. Arc uses its `storage_key` as that id, so nothing needs to be
# remembered about Crate's own generated file id.

CRATE_FOLDER = "arc"  # the folder in Crate's vault (it takes at most 3 levels, [A-Za-z0-9._-] only)
_CRATE_LINK_TTL_SECONDS = 60  # a link made to read a file right now: used at once, so it need not live long


class CrateError(OSError):
    """Crate answered with an error, or could not be understood. An OSError, like a network failure, so the download
    route's "storage temporarily unavailable" (503) answer covers it. A MISSING file is not this: it is reported
    as FileNotFoundError, the way the other providers report it."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class CrateSettings:
    """What a call to Crate needs, as the settings hold it NOW. Read on the event loop before a blocking call is
    handed to a worker thread (the settings store must not be used by two threads at once: see the module note)."""

    base_url: str
    api_key: str
    connect_timeout: int = 10
    read_timeout: int = 60
    redirect_over_mb: int = 0
    redirect_always: bool = False

    @classmethod
    def read(cls, config: StorageConfig | None) -> CrateSettings:
        """The settings for the Crate storage `config`."""
        if config is None:
            raise RuntimeError("a Crate call needs the storage it is for")
        return cls._for_storage(config)

    @classmethod
    def _for_storage(cls, config: StorageConfig) -> CrateSettings:
        if config.kind != "crate":
            raise RuntimeError(f"storage {config.title!r} is a {config.kind} storage, not Crate")
        base_url = (config.endpoint or "").strip().rstrip("/")
        if not base_url:
            raise RuntimeError(f"storage {config.title!r} has no endpoint set")
        api_key = str(_secret_value(config.secret_ref) or "").strip()
        if not api_key:
            raise RuntimeError(
                f"storage {config.title!r}: the secret {config.secret_ref!r} is not set - "
                f"run: arc settings set {config.secret_ref or '<key>'} <value> --secret"
            )
        return cls(
            base_url=base_url,
            api_key=api_key,
            connect_timeout=int(config.option("connect_timeout_seconds", 10)),
            read_timeout=int(config.option("read_timeout_seconds", 60)),
            redirect_over_mb=max(0, int(config.redirect_over_mb or 0)),
            redirect_always=bool(config.redirect_always),
        )


def _form_filename(name: str | None, fallback: str) -> str:
    """A file name that is safe inside a multipart header: the user's own name with path separators, quotes and
    control characters replaced, no leading or trailing dots or spaces, cut to 255 characters. Falls back to
    `fallback` (the storage key's last part) when nothing is left."""
    replaced = "".join("_" if (ch in '"\\/' or ord(ch) < 32 or ord(ch) == 127) else ch for ch in (name or ""))
    return replaced.strip().strip(".").strip()[:255] or fallback


class _MultipartBody:
    """A multipart/form-data request body read piece by piece: the head (the fields and the start of the file part),
    then the file itself, then the closing boundary. The file is never held in memory, and the exact length is
    known before the first byte is sent, so the request carries a Content-Length instead of being chunked."""

    def __init__(self, fields: dict[str, str], filename: str, content: Any, size: int) -> None:
        self.boundary = "arcCrate" + os.urandom(12).hex()
        head = "".join(
            f'--{self.boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
            for name, value in fields.items()
        )
        head += (
            f'--{self.boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        )
        self._parts: list[Any] = [head.encode(), content, f"\r\n--{self.boundary}--\r\n".encode()]
        self.length = len(self._parts[0]) + size + len(self._parts[2])
        self._index = 0

    def _read_part(self, count: int) -> bytes:
        part = self._parts[self._index]
        if isinstance(part, bytes):
            self._parts[self._index] = part[count:]  # what is left of the head or tail
            return part[:count]
        return part.read(count)

    def read(self, count: int = -1) -> bytes:
        count = 1024 * 1024 if count is None or count < 0 else count
        while self._index < len(self._parts):
            chunk = self._read_part(count)
            if chunk:
                return chunk
            self._index += 1
        return b""


class CrateProvider:
    """Files kept in a Crate server. Like the S3 provider, every file goes up PRIVATE, unconditionally:
    `FilerFile.private` is an Arc-layer decision (enforced by the serve endpoint), and Arc reaches the bytes with a
    short-lived link it asks Crate for - Crate's own permanent public URLs are never used.

    Three things differ from S3 and local disk:

      * DELETE IS SOFT in Crate: the file vanishes at once (and its id can be uploaded again), but its bytes stay on
        Crate's disk for `purge.retention_days` (default 30) before Crate's own job removes them.
      * Crate decides the content type itself, from the bytes. Arc keeps its own `content_type` in `FilerFile`.
      * Crate keeps TWO names: the `id` (Arc's storage key: how Arc finds the file again) and the `name` (what the
        browser saves a download as). Arc sends the user's original file name as the `name`, so a download that
        goes straight from Crate keeps it.
    """

    def __init__(self) -> None:
        import urllib3  # arc: fixed address

        # One pool for every call (it is safe to share between threads). Retries only where nothing has been sent
        # yet (a failed connection): a request that reached Crate is never repeated behind the caller's back.
        self._http = urllib3.PoolManager(
            maxsize=16, retries=urllib3.Retry(total=2, connect=2, read=0, status=0, redirect=0)
        )

    # -- one HTTP call ---------------------------------------------------------------------------------------------

    def _call(
        self,
        s: CrateSettings,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: Any = None,
        key_needed: bool = True,
        stream: bool = False,
    ) -> Any:
        import urllib3  # arc: fixed address

        sent = dict(headers or {})
        if key_needed:
            sent["Authorization"] = f"Bearer {s.api_key}"
        return self._http.request(
            method,
            s.base_url + path,
            headers=sent,
            body=body,
            preload_content=not stream,
            decode_content=False,
            timeout=urllib3.Timeout(connect=s.connect_timeout, read=s.read_timeout),
        )

    @staticmethod
    def _problem(response: Any, what: str) -> CrateError:
        """An error from Crate (`{"error": "..."}`), as an exception that says what failed and why."""
        try:
            detail = json.loads(response.data or b"{}").get("error", "")
        except (ValueError, AttributeError):
            detail = ""
        return CrateError(f"Crate: {what} failed with status {response.status}: {detail}".rstrip(": "), status=response.status)

    @staticmethod
    def _id_path(key: str) -> str:
        return quote(key, safe="")  # the id is matched exactly, slashes included: encode all of it

    # -- upload ----------------------------------------------------------------------------------------------------

    def _upload(self, s: CrateSettings, key: str, content: Any, size: int, filename: str | None = None) -> None:
        # `id` is how Arc finds the file again (its storage key); `name` is only what the browser saves it as
        body = _MultipartBody(
            {"path": CRATE_FOLDER, "private": "1", "id": key},
            _form_filename(filename, key.rsplit("/", 1)[-1]),
            content,
            size,
        )
        response = self._call(
            s,
            "POST",
            "/v1/files",
            headers={
                "Content-Type": f"multipart/form-data; boundary={body.boundary}",
                "Content-Length": str(body.length),
            },
            body=body,
        )
        if response.status != 201:
            raise self._problem(response, f"upload of {key!r}")

    async def save(self, key: str, content: bytes, *, content_type: str, config=None, filename=None) -> None:
        s = CrateSettings.read(config)

        def _do() -> None:
            self._upload(s, key, io.BytesIO(content), len(content), filename)

        await asyncio.to_thread(_do)

    async def save_file(
        self, key: str, source: Path, *, size: int, content_type: str, move: bool = False, config=None, filename=None
    ) -> None:
        """Upload the file at `source`, streamed from the disk (Crate never takes it over: `move` makes no
        difference here). The length sent is the file's real length, not `size`."""
        s = CrateSettings.read(config)

        def _do() -> None:
            with open(source, "rb") as handle:
                self._upload(s, key, handle, os.fstat(handle.fileno()).st_size, filename)

        await asyncio.to_thread(_do)

    # -- links and reading -----------------------------------------------------------------------------------------

    def _link(self, s: CrateSettings, key: str, *, ttl: int, disposition: str | None = None) -> str:
        """A temporary link to the ORIGINAL bytes of `key`, as Crate wrote it (an address browsers can reach)."""
        request: dict[str, Any] = {"original": True, "ttl_secs": ttl}
        if disposition:
            request["disposition"] = disposition
        response = self._call(
            s,
            "POST",
            f"/v1/files/link/{self._id_path(key)}",
            headers={"Content-Type": "application/json"},
            body=json.dumps(request).encode(),
        )
        if response.status == 404:
            raise FileNotFoundError(key)
        if response.status != 200:
            raise self._problem(response, f"making a link for {key!r}")
        try:
            return str(json.loads(response.data)["url"])
        except (ValueError, KeyError, TypeError) as exc:
            raise CrateError(f"Crate: the link answer for {key!r} was not understood", status=response.status) from exc

    def _open(self, s: CrateSettings, key: str) -> Any:
        """The open, unread download of `key`, fetched from the address ARC uses for Crate: the link names Crate's
        public address, which this server may not be able to reach (or should not leave the host to reach)."""
        url = urlsplit(self._link(s, key, ttl=_CRATE_LINK_TTL_SECONDS))
        response = self._call(
            s, "GET", url.path + (f"?{url.query}" if url.query else ""), key_needed=False, stream=True
        )
        if response.status == 200:
            return response
        response.drain_conn()
        if response.status == 404:
            raise FileNotFoundError(key)
        raise CrateError(f"Crate: reading {key!r} failed with status {response.status}", status=response.status)

    async def read(self, key: str, config=None) -> bytes:
        s = CrateSettings.read(config)

        def _do() -> bytes:
            response = self._open(s, key)
            try:
                return response.read()
            finally:
                response.release_conn()

        return await asyncio.to_thread(_do)

    async def read_stream(self, key: str, chunk_size: int | None = None, config=None) -> AsyncIterator[bytes]:
        chunk_size = chunk_size or stream_chunk_bytes()
        s = CrateSettings.read(config)
        response = await asyncio.to_thread(self._open, s, key)
        try:
            while True:
                chunk = await asyncio.to_thread(response.read, chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            await asyncio.to_thread(response.release_conn)

    async def redirect_url(
        self,
        key: str,
        size: int,
        *,
        content_type: str,
        content_disposition: str,
        expires: int = 300,
        config=None,
    ) -> str | None:
        """A short-lived link that lets the BROWSER download from Crate itself, or None when the file should be sent
        through this server instead (the same idea as `S3Provider.redirect_url`: a big file sent from here sits in
        the worker). When the storage's `redirect_always` is on every download is sent to Crate; otherwise only a
        file bigger than `redirect_over_mb` (0 = never). The address in the link is the one Crate was set up to
        publish (its `public_base_url`), so it must be reachable by browsers. The browser saves the file under the
        name Crate was given when it was uploaded: the user's own file name."""
        s = CrateSettings.read(config)
        if not s.redirect_always and (s.redirect_over_mb <= 0 or size <= s.redirect_over_mb * 1024 * 1024):
            return None
        shown = "inline" if content_disposition.lower().startswith("inline") else "attachment"
        return await asyncio.to_thread(self._link, s, key, ttl=expires, disposition=shown)

    # -- delete ----------------------------------------------------------------------------------------------------

    async def delete(self, key: str, config=None) -> None:
        s = CrateSettings.read(config)

        def _do() -> None:
            response = self._call(s, "DELETE", f"/v1/files/{self._id_path(key)}")
            if response.status not in (204, 404):  # already gone is fine: deleting twice must not fail
                raise self._problem(response, f"delete of {key!r}")

        await asyncio.to_thread(_do)

    async def check(self, config=None) -> str:
        """Is Crate there, and does it accept this key? Reads only (a folder listing with the key). Not /healthz: a
        production Nginx keeps that one for the server itself."""
        s = CrateSettings.read(config)

        def _do() -> str:
            listing = self._call(s, "GET", f"/v1/files/list?path={CRATE_FOLDER}")
            if listing.status == 401:
                raise CrateError("Crate: the API key was refused (401)", status=401)
            if listing.status not in (200, 404):  # 404: nothing uploaded yet, so the folder is not there
                raise self._problem(listing, "the key check")
            return f"{s.base_url} is up and accepts the API key"

        return await asyncio.to_thread(_do)

    async def link_or_copy(self, existing_key: str, new_key: str) -> None:
        raise NotImplementedError("Crate has no copy: dedup is local-only, like S3")


PROVIDERS: dict[str, StorageProvider] = {"local": LocalProvider(), "s3": S3Provider(), "crate": CrateProvider()}
