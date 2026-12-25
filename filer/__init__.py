"""filer — ARC provider plugin: secure attachment storage.

Exports `arc.filer`: upload/get_file/sign_url/attach_urls/delete, backed
by pluggable storage providers (filer.providers.PROVIDERS — local disk by
default, S3 alongside it, both usable in the same instance at once).
Files are public or private; a private file's URL is a short-lived,
signature+expiry-validated bearer link, validated identically whether
nginx (production) or gateway itself (`arc run`, dev) sits in front —
see filer.tokens for the exact algorithm and why it deliberately matches
nginx's own `secure_link_md5` scheme rather than inventing a new one.

Full design: docs/filer-attachment-storage-proposal.md. This module
implements that proposal; treat this docstring as a pointer to it, not a
duplicate of it.

Authorization is NOT this plugin's job (docs §8): `sign_url`/
`attach_urls`/`delete` are trusted server-side primitives with no caller
checks of their own, the same posture `arc.relay.call()` already takes —
RBAC lives at whichever business endpoint's role gate a request actually
crosses. filer has no public "sign this file_id for me" HTTP endpoint at
all; a signed URL only ever reaches a client through an endpoint that
already decided the caller may see it.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import arc
from arc import permissions
from relay.resolvers import FieldResolver

from . import clamd as _clamd
from . import content_types as _content_types
from . import quarantine as _quarantine
from . import sniff as _sniff
from . import uploads as _uploads

CAPABILITY = "filer"

LOCAL_ROOT_KEY = "filer_local_root"
DEFAULT_STORAGE_KEY = "filer_default_storage"
ALLOWED_CONTENT_TYPES_KEY = "filer_allowed_content_types"
MAX_UPLOAD_BYTES_KEY = "filer_max_upload_bytes"
SCAN_PUBLIC_KEY = "filer_scan_public"
SCAN_PRIVATE_KEY = "filer_scan_private"
ALLOW_PUBLIC_UPLOADS_KEY = "filer_allow_public_uploads"
VERIFY_CONTENT_TYPE_KEY = "filer_verify_content_type"
CLAMAV_SOCKET_KEY = "filer_clamav_socket"
PURGE_AFTER_DAYS_KEY = "filer_purge_after_days"
ORPHAN_GRACE_HOURS_KEY = "filer_orphan_grace_hours"
DEFAULT_LINK_TTL_KEY = "filer_default_link_ttl_seconds"
PUBLIC_URL_KEY = "filer_public_url"
LINKS_ONE_TIME_KEY = "filer_links_one_time"
ONE_TIME_MODE_KEY = "filer_one_time_mode"
ONE_TIME_MODES = frozenset({"bound", "strict"})
SIGNING_SECRET_KEY = "filer_signing_secret"
URL_SIGNING_SCHEME_KEY = "filer_url_signing_scheme"
# The upload ROUTE's own outer ASGI body ceiling (gateway/router.py's
# RouteEntry.max_body_bytes) — deliberately separate from
# MAX_UPLOAD_BYTES_KEY above, which is the live-editable, per-file-content
# business rule checked inside upload() AFTER the body's already been
# read. This one is read ONCE at import time (boot), same "fixed until
# restart" posture gateway_max_body_bytes itself already has — it exists
# so file_upload can accept a much larger request than the gateway-wide
# default (10MB) without raising that shared ceiling for every other
# JSON endpoint too.
MAX_REQUEST_BODY_BYTES_KEY = "filer_max_request_body_bytes"
#: The same idea for the route that STREAMS its body to disk (`POST /files/upload`): the whole request, file plus
#: the form around it. Separate from the key above because the two limits protect different things: the one above
#: bounds a body the gateway holds IN MEMORY (an upload endpoint that reads `request.form()`: hrms's employee
#: documents), so it stays small; this one bounds a body that is only ever written to disk.
MAX_UPLOAD_REQUEST_BYTES_KEY = "filer_max_upload_request_bytes"
STREAM_CHUNK_KB_KEY = "filer_stream_chunk_kb"
SCAN_MAX_BYTES_KEY = "filer_scan_max_bytes"
SCAN_TIMEOUT_SECONDS_KEY = "filer_scan_timeout_seconds"
UPLOAD_STALE_MINUTES_KEY = "filer_upload_stale_minutes"

DEFAULT_STORAGE = "local"
DEFAULT_CLAMAV_SOCKET = "/var/run/clamav/clamd.ctl"
DEFAULT_PURGE_AFTER_DAYS = 30
DEFAULT_ORPHAN_GRACE_HOURS = 24
DEFAULT_LINK_TTL_SECONDS = 300
DEFAULT_MAX_UPLOAD_BYTES = 1024 * 1024 * 1024  # 1 GiB for one file
#: The most a file can be, whatever the setting says: `filerfile.size_bytes` is a 32-bit INTEGER column.
HARD_MAX_UPLOAD_BYTES = 2**31 - 1
#: What the multipart framing, the part headers and the small form fields add to the file inside one request.
REQUEST_OVERHEAD_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_UPLOAD_REQUEST_BYTES = DEFAULT_MAX_UPLOAD_BYTES + REQUEST_OVERHEAD_BYTES
DEFAULT_MAX_REQUEST_BODY_BYTES = (
    60 * 1024 * 1024
)  # 60MB — for a body held in memory; generous headroom over the 30-50MB use case named for it
#: ClamAV's own default `StreamMaxLength` / `MaxFileSize` is 25 MB: a bigger stream is refused (or, for a file
#: over `MaxFileSize`, reported clean WITHOUT being scanned unless `AlertExceedsMax yes`), so a bigger file is
#: not sent. Match this to your clamd.conf.
DEFAULT_SCAN_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_SCAN_TIMEOUT_SECONDS = 120
DEFAULT_UPLOAD_STALE_MINUTES = 60
SCAN_RETRY_AFTER_MINUTES = 5  # a pending file whose scan did not finish is picked up again after this long

_logger = logging.getLogger("arc.filer")


def _log_redis_failure(exc: Exception) -> None:
    _logger.warning("one-time link: Redis did not answer (%s: %s)", type(exc).__name__, exc)


def one_time_subject(file_id: str, nonce: str) -> str:
    """What the signature of a one-time link covers: the file and the link's own random id."""
    return f"/files/{file_id}?ot={nonce}"

# Explicit allowlist only — content types NOT in this map get ".bin" and
# are always forced to download (never rendered inline), regardless of
# what the uploader's browser claimed the content-type was. Never derive
# an extension from the user's own filename (docs §9 — extension
# spoofing / path-traversal-adjacent risk).
_EXTENSION_FOR: dict[str, str] = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/gif": ".gif",
    "image/webp": ".webp",
    "application/pdf": ".pdf",
    "text/plain": ".txt",
    "application/msword": ".doc",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.ms-excel": ".xls",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/zip": ".zip",
}

# Only these ever render inline (Content-Disposition: inline) — every
# other content type is forced to `attachment` in the serve endpoint,
# regardless of what's in _EXTENSION_FOR above. This, plus the global
# X-Content-Type-Options: nosniff gateway's security_headers_middleware
# already sets, is what stops an uploaded .html/.svg/.js from ever being
# rendered same-origin (docs §9/§12 #3).
_INLINE_ALLOWLIST = frozenset(
    {"image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf"}
)

# Verdicts a dedup source may safely hand its checksum-sibling without a
# fresh scan (docs §6's table) — anything not covered here (pending,
# deleted, or a policy mismatch on 'skipped') falls through to a real
# scan in upload()'s own logic, not this set.
_INHERITABLE_STATUSES = frozenset({"clean", "infected"})

_FILE_FIELDS: dict[str, dict[str, str]] = {}  # table -> {field_name: "FILE"|"MULTIFILE"}

# upload()'s optional `path` — a caller-chosen organizational folder, never
# the filename (storage_key's own server-generated component still owns
# collision/traversal safety, below). "/"-separated segments only.
_UNGROUPED_PATH = "ungrouped"
_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_MAX_PATH_DEPTH = 4


def _normalize_path(path: str | None) -> str:
    """Empty/omitted -> the shared 'ungrouped' bucket (same for public and
    private, since visibility is already a separate prefix, below) — never
    a silent default file lands at the storage root. Anything else must be
    a clean, bounded "/"-separated path: each segment letters/digits/`_`/
    `-` only (so a literal `.`/`..` segment is already impossible, not
    merely blocked by a second check), no empty segments (rules out a
    leading/trailing/doubled "/"), capped depth. A bad path is a clean,
    named 400 here — LocalProvider's own containment check (providers.py)
    stays as a second, independent backstop, not the only guard."""
    if not path or not path.strip("/"):
        return _UNGROUPED_PATH
    segments = path.strip("/").split("/")
    if len(segments) > _MAX_PATH_DEPTH:
        arc.relay.throw(f"Path may be at most {_MAX_PATH_DEPTH} levels deep.", code="invalid_path")
    for segment in segments:
        if not _PATH_SEGMENT_RE.match(segment):
            arc.relay.throw(
                f"Path segment {segment!r} is invalid — only letters, digits, '_', and '-' are allowed "
                f"per segment, separated by '/'.",
                code="invalid_path",
            )
    return "/".join(segments)


@dataclass
class _BytesSource:
    """An upload whose bytes are in memory."""

    content: bytes

    def head(self, count: int) -> bytes:
        """The first `count` bytes."""
        return self.content[:count]

    async def put(self, provider: Any, key: str, content_type: str, filename: str | None = None) -> None:
        await provider.save(key, self.content, content_type=content_type, filename=filename)


@dataclass
class _FileSource:
    """An upload whose bytes are in a file on disk (a spool file, usually)."""

    path: Path
    size: int
    move: bool

    def head(self, count: int) -> bytes:
        """The first `count` bytes. Blocking (a file read): run it in a thread."""
        with open(self.path, "rb") as handle:
            return handle.read(count)

    async def put(self, provider: Any, key: str, content_type: str, filename: str | None = None) -> None:
        await provider.save_file(
            key, self.path, size=self.size, content_type=content_type, move=self.move, filename=filename
        )


def _measure(path: Path) -> tuple[int, str]:
    """The size and SHA-256 of a file, read in pieces. Blocking: run it in a thread."""
    with open(path, "rb") as handle:
        digest = hashlib.file_digest(handle, "sha256")
    return path.stat().st_size, digest.hexdigest()


_ABSOLUTE_PATH = re.compile(r"(?<![\w.~/])/(?:[\w.@+-]+/)+[\w.@+-]+")


def shorten_paths(text: str) -> str:
    """`text` with machine paths made short enough for the Health page: the project folder becomes its own name
    (`/Users/me/arc-desk/files` -> `arc-desk/files`), and any other absolute path keeps only its last two parts
    (`/var/run/clamav/clamd.ctl` -> `clamav/clamd.ctl`), so a report never shows where on the machine things are."""
    from arc.runtime import find_project_root

    try:
        root = find_project_root()
    except Exception:  # noqa: BLE001 - no project (a bare test): nothing to make relative to
        root = None
    if root is not None:
        text = text.replace(str(root), root.name)
    return _ABSOLUTE_PATH.sub(lambda m: "/".join(m.group(0).split("/")[-2:]), text)


class FilerProvider:
    def __init__(self, kernel: Any) -> None:
        self._kernel = kernel

    # ------------------------------------------------------------------ #
    # Settings
    # ------------------------------------------------------------------ #
    def default_storage(self) -> str:
        return arc.settings.get(DEFAULT_STORAGE_KEY)

    def allowed_content_types(self) -> frozenset[str]:
        """The content types an upload may declare (`filer_allowed_content_types`): the default list until it is set,
        exactly the list once it is, and an EMPTY set when it was emptied - then nothing is allowed. Never "any"."""
        return _content_types.parse(arc.settings.get(ALLOWED_CONTENT_TYPES_KEY))

    def require_uploads_possible(self) -> None:
        """Refuses (400, `content_type_not_allowed`) at once when `filer_allowed_content_types` has been emptied,
        because then no file can pass: the upload endpoint calls it before reading a byte, so nobody sends a file
        to be told so."""
        if not self.allowed_content_types():
            arc.relay.throw(_content_types.problem("", frozenset()), code="content_type_not_allowed")

    def max_upload_bytes(self) -> int:
        """The biggest single file: `filer_max_upload_bytes` (default 1 GiB), never above what the database can
        record for a size (`HARD_MAX_UPLOAD_BYTES`). Empty or 0 means that ceiling."""
        value = arc.settings.get(MAX_UPLOAD_BYTES_KEY)
        if not value or value <= 0:
            return HARD_MAX_UPLOAD_BYTES
        return min(int(value), HARD_MAX_UPLOAD_BYTES)

    def scan_max_bytes(self) -> int:
        """The biggest file that is sent to the scanner (0 = no cap). A bigger one is marked skipped."""
        return max(0, int(arc.settings.get(SCAN_MAX_BYTES_KEY) or 0))

    def scan_timeout_seconds(self) -> float:
        return float(max(1, int(arc.settings.get(SCAN_TIMEOUT_SECONDS_KEY) or DEFAULT_SCAN_TIMEOUT_SECONDS)))

    def upload_stale_minutes(self) -> int:
        return max(1, int(arc.settings.get(UPLOAD_STALE_MINUTES_KEY) or DEFAULT_UPLOAD_STALE_MINUTES))

    def scan_enabled(self, *, private: bool) -> bool:
        key = SCAN_PRIVATE_KEY if private else SCAN_PUBLIC_KEY
        return arc.settings.get(key)

    def verify_content_type(self) -> bool:
        """Is an upload's content checked against the type it declares (`filer_verify_content_type`, on by default)?"""
        return bool(arc.settings.get(VERIFY_CONTENT_TYPE_KEY))

    def allow_public_uploads(self) -> bool:
        """Is anybody allowed to upload a file as public? (`filer_allow_public_uploads`, on by default.)"""
        return bool(arc.settings.get(ALLOW_PUBLIC_UPLOADS_KEY))

    def require_visibility_allowed(self, *, private: bool) -> None:
        """Refuses (403, `public_upload_disabled`) a PUBLIC file while `filer_allow_public_uploads` is off. A private
        one always passes. Called before a byte of an upload is read (the upload endpoint) and again where the row is
        written (`_store`, which every way of storing a file goes through), so no path can skip it."""
        if not private and not self.allow_public_uploads():
            arc.relay.throw(
                "Public uploads are turned off on this server: every file must be private.",
                status=403,
                code="public_upload_disabled",
            )

    def clamav_socket(self) -> str:
        return arc.settings.get(CLAMAV_SOCKET_KEY)

    def max_request_body_bytes(self) -> int:
        return arc.settings.get(MAX_REQUEST_BODY_BYTES_KEY)

    async def antivirus_status(self) -> dict:
        """Live connectivity check against the configured ClamAV socket —
        ClamAV/clamd is the only scanner engine this plugin actually
        integrates with today (docs §7); `available_engines` is a list
        rather than one fixed field so a second engine can be added later
        without an API shape change, but it genuinely only ever has one
        entry right now — no other engine is wired up to claim otherwise."""
        socket_path = self.clamav_socket()
        connected, version = False, None
        try:
            connected = await asyncio.wait_for(_clamd_ping(socket_path), timeout=2.0)
        except Exception:
            connected = False
        if connected:
            try:
                version = await asyncio.wait_for(_clamd_version(socket_path), timeout=2.0)
            except Exception:
                version = None  # VERSION being unavailable/erroring never flips `connected`
        backlog = await arc.relay.sql(
            'SELECT count(*) AS pending, min(created_at) AS oldest FROM "filerfile" WHERE status = $1', "pending"
        )
        oldest = backlog[0]["oldest"] if backlog else None
        return {
            "engine": "ClamAV",
            "socket": socket_path,
            "connected": connected,
            "version": version,
            "scan_public": self.scan_enabled(private=False),
            "scan_private": self.scan_enabled(private=True),
            "available_engines": ["ClamAV"],
            # files uploaded and waiting for a verdict (not downloadable until they get one), and how long the
            # oldest has waited: a growing number with `connected` false is a scanner that is down
            "pending_scans": int(backlog[0]["pending"]) if backlog else 0,
            "oldest_pending_seconds": int((arc.tz.utcnow() - oldest).total_seconds()) if oldest else None,
            "max_scan_bytes": self.scan_max_bytes(),
        }

    #: How long the Health page waits for one storage to answer before calling it down. The whole report must
    #: come back inside the page's own 5 seconds, and every storage is asked at the same time.
    _STORAGE_HEALTH_TIMEOUT = 3.0

    async def health(self) -> dict:
        """The standard report (admin/_health.py describes it): each configured storage with its own health
        (the same read-only check as the admin's "test connection"), and the antivirus engine. A failing storage
        or a scanner that is down while scanning is on is `down`; scanning being off is not a fault."""
        from filer import storages as _storages

        async def probe(entry: dict) -> dict:
            title, kind = entry["title"], entry["kind"]
            label = f"Storage {title} ({kind})"
            try:
                result = await asyncio.wait_for(
                    (await _storages.provider(title)).check(), timeout=self._STORAGE_HEALTH_TIMEOUT
                )
            except asyncio.TimeoutError:
                return {"label": label, "status": "down", "detail": f"No answer within {self._STORAGE_HEALTH_TIMEOUT:g} s"}
            except Exception as exc:  # noqa: BLE001 - whatever is wrong with a storage is the finding
                return {"label": label, "status": "down", "detail": shorten_paths(f"{type(exc).__name__}: {exc}")}
            check = {
                "label": label,
                "status": "ok" if result["ok"] else "down",
                "detail": shorten_paths(str(result.get("detail") or "")),
            }
            if "ms" in result:
                check["ms"] = result["ms"]
            return check

        try:
            listed = await _storages.list_storages()
        except Exception as exc:  # noqa: BLE001 - a database that does not answer is the finding
            return {
                "ok": False,
                "error": str(exc),
                "checks": [{"label": "Storages", "status": "down", "detail": shorten_paths(str(exc))}],
            }
        storage_checks, av = await asyncio.gather(
            asyncio.gather(*(probe(entry) for entry in listed)),
            self._antivirus_check(),
        )
        healthy = sum(1 for c in storage_checks if c["status"] == "ok")
        checks = [*storage_checks, av["check"]]
        metrics = [
            {"label": "Configured storages", "value": len(listed), "hint": "The built-in local storage plus the ones added in Settings"},
            {"label": "Healthy storages", "value": healthy, "hint": "Answered their read-only check"},
            {"label": "Files stored", "value": sum(int(entry.get("files") or 0) for entry in listed)},
        ]
        if av["pending"]:
            metrics.append({"label": "Files awaiting a scan", "value": av["pending"]})
        return {
            "ok": all(c["status"] != "down" for c in checks),
            "checks": checks,
            "metrics": metrics,
        }

    async def _antivirus_check(self) -> dict:
        """The antivirus engine as one check, plus how many files wait for a verdict."""
        try:
            status = await asyncio.wait_for(self.antivirus_status(), timeout=4.5)
        except asyncio.TimeoutError:
            return {"pending": 0, "check": {"label": "Antivirus (ClamAV)", "status": "down", "detail": "No answer in time"}}
        except Exception as exc:  # noqa: BLE001 - shown on the page
            return {"pending": 0, "check": {"label": "Antivirus (ClamAV)", "status": "down", "detail": shorten_paths(f"{type(exc).__name__}: {exc}")}}
        scanning = [name for name, on in (("private", status["scan_private"]), ("public", status["scan_public"])) if on]
        scope = f"scanning {' and '.join(scanning)} uploads" if scanning else "scanning is off"
        pending = int(status["pending_scans"] or 0)
        if status["connected"]:
            version = f" {status['version']}" if status["version"] else ""
            check = {"status": "ok", "detail": f"Connected{version}; {scope}"}
        elif scanning:
            waiting = f"; {pending} file(s) waiting for a scan" if pending else ""
            check = {"status": "down", "detail": shorten_paths(f"Not reachable at {status['socket']}; {scope}{waiting}")}
        else:
            check = {"status": "ok", "detail": f"Not connected; {scope}"}
        return {"pending": pending, "check": {"label": "Antivirus (ClamAV)", **check}}

    def purge_after_days(self) -> int:
        return arc.settings.get(PURGE_AFTER_DAYS_KEY)

    def orphan_grace_hours(self) -> int:
        """How old a file must be before the nightly cleanup may treat it as
        abandoned (see tasks/reconcile.py). A file is uploaded first and
        attached to its record a moment later, so a brand-new file that
        nothing refers to yet is normal, not an orphan."""
        return arc.settings.get(ORPHAN_GRACE_HOURS_KEY)

    def default_link_ttl_seconds(self) -> int:
        return arc.settings.get(DEFAULT_LINK_TTL_KEY)

    def url_signing_scheme(self) -> str:
        """"md5" (the default — nginx secure_link_md5 parity, see
        filer.tokens' own module docstring for why that stays the
        default) or "hmac-sha256" (stronger, opt-in, breaks nginx
        parity). Validated here, not via declare()'s own `type=` (which
        only covers int/float/bool/str, no enum support) — a bad value
        fails clearly the moment anything tries to sign or verify a URL,
        naming exactly what's wrong and what's allowed, rather than
        silently falling back to a different scheme than the operator
        typed."""
        from filer import tokens

        value = arc.settings.get(URL_SIGNING_SCHEME_KEY) or tokens.DEFAULT_SCHEME
        if value not in tokens.SCHEMES:
            raise RuntimeError(
                f"'{URL_SIGNING_SCHEME_KEY}' is set to {value!r} — must be one of "
                f"{sorted(tokens.SCHEMES)}."
            )
        return value

    def _signing_secret(self) -> str:
        """Generated once, at boot, by register()'s own _ensure_signing_secret
        (see its docstring for why NOT lazily here on first use, the old
        shape) — mirrors how `.arc/arc.mkey` bootstraps itself, rather than
        requiring a manual `arc settings set` before the plugin works at
        all. Read fresh every call (not cached at construction) so a
        manually-rotated secret takes effect without a restart, same
        reasoning as LocalProvider's own root.

        register() guarantees this is already set by the time any request
        can reach here — a missing value at this point means register()
        itself never ran (this FilerProvider was constructed outside a
        normal arc.boot()), not a race to paper over here."""
        value = arc.settings.get(SIGNING_SECRET_KEY, reveal=True)
        if not value:
            raise RuntimeError(
                f"'{SIGNING_SECRET_KEY}' is unset — filer.register() should have "
                f"generated it at boot; was this FilerProvider constructed without "
                f"going through arc.boot()?"
            )
        return value

    # ------------------------------------------------------------------ #
    # Upload — dedup (hardlink-or-copy, local only) + scan-verdict
    # inheritance; see docs §6 for the full status-inheritance table.
    #
    # Every upload goes through ONE pipeline (`_store`), whether its bytes are in memory (`upload`) or in a file
    # on disk (`upload_file`, what a streamed request produces):
    #   1. validate (storage, content type, size) and decide the key;
    #   2. insert the row with status `uploading` - before any byte is stored, so a crash at any later point
    #      leaves a row the janitor (tasks/uploads.py) can find, never an object nobody knows about;
    #   3. place the bytes: hardlink a deduplicated copy (local), or save / save_file;
    #   4. set the final status: `pending` (a scan will decide), `skipped` (scanning is off), or the verdict a
    #      deduplicated copy inherits;
    #   5. queue the scan job when the status is `pending`.
    # A failure in 3 removes the row and the object again.
    # ------------------------------------------------------------------ #
    def receive_upload(self, request: Any, *, field: str = "file") -> _uploads.ReceivedUpload:
        """`async with arc.filer.receive_upload(request) as received:` - take the file of an upload request
        into a private spool file while it arrives (see filer.uploads). `received.file` has the temporary
        `path`, `size`, `sha256`, `filename` and `content_type`; hand them to `upload_file(..., move=True)`.
        The content type is checked against `filer_allowed_content_types` as the part's headers arrive, and the
        size limit as the bytes do, so a refused upload stops early. Works on a streaming route
        (`stream_body=True`, the file never held in memory) and on an ordinary one (the body is already
        in memory)."""
        allowed = self.allowed_content_types()  # read here, on the event loop, not inside the callback

        def check_file(_name: str, _filename: str, content_type: str) -> None:
            problem = _content_types.problem(content_type, allowed)
            if problem:
                arc.relay.throw(problem, code="content_type_not_allowed")

        settings = _uploads.UploadSettings.read(max_file_bytes=self.max_upload_bytes())
        return _uploads.ReceivedUpload(request, settings, field=field, check_file=check_file)

    async def upload(
        self,
        content: bytes,
        filename: str,
        *,
        content_type: str,
        storage: str | None = None,
        private: bool = True,
        path: str | None = None,
    ) -> dict:
        """Store `content` (already in memory). For a big file use `receive_upload` + `upload_file` instead."""
        return await self._store(
            _BytesSource(content),
            filename=filename,
            content_type=content_type,
            size=len(content),
            checksum=hashlib.sha256(content).hexdigest(),
            storage=storage,
            private=private,
            path=path,
        )

    async def upload_file(
        self,
        file_path: Any,
        filename: str,
        *,
        content_type: str,
        size: int | None = None,
        checksum: str | None = None,
        storage: str | None = None,
        private: bool = True,
        path: str | None = None,
        move: bool = False,
    ) -> dict:
        """Store the file at `file_path` without reading it into memory. `size` and `checksum` (the SHA-256 hex
        digest) are what `receive_upload` already worked out while the file arrived; leave them out and they are
        computed here. `move=True` hands the file over: local storage renames it into place (nothing is copied),
        and it may no longer exist afterwards."""
        file_path = Path(file_path)
        if size is None or checksum is None:
            size, checksum = await asyncio.to_thread(_measure, file_path)
        return await self._store(
            _FileSource(file_path, size, move),
            filename=filename,
            content_type=content_type,
            size=size,
            checksum=checksum,
            storage=storage,
            private=private,
            path=path,
        )

    async def _store(
        self,
        source: _BytesSource | _FileSource,
        *,
        filename: str,
        content_type: str,
        size: int,
        checksum: str,
        storage: str | None,
        private: bool,
        path: str | None,
    ) -> dict:
        from filer import storages as _storages

        storage = storage or self.default_storage()
        provider = await _storages.upload_target(storage)  # refuses an unknown storage, or one not taking uploads

        self.require_visibility_allowed(private=private)  # the one place every way of storing a file passes
        problem = _content_types.problem(content_type, self.allowed_content_types())
        if problem:
            arc.relay.throw(problem, code="content_type_not_allowed")
        if self.verify_content_type():  # the setting is read here, on the event loop; the file read is not
            problem = _sniff.mismatch(content_type, await asyncio.to_thread(source.head, _sniff.HEAD_BYTES))
            if problem:
                arc.relay.throw(problem, code="content_type_mismatch")
        max_bytes = self.max_upload_bytes()
        if size > max_bytes:
            arc.relay.throw(
                f"File exceeds the {max_bytes}-byte upload limit.", code="file_too_large"
            )

        normalized_path = _normalize_path(path)
        visibility_dir = "private" if private else "public"
        file_id = f"{'pri' if private else 'pub'}_{secrets.token_urlsafe(16)}"
        ext = _EXTENSION_FOR.get(content_type, ".bin")
        storage_key = f"{visibility_dir}/{normalized_path}/{file_id}{ext}"
        scanning = self.scan_enabled(private=private)  # read once, here, on the event loop
        # A file for a remote storage is scanned BEFORE it is sent there: it waits in quarantine on this server, and
        # only a verdict that lets it be served (clean, or not scanned) moves it on. One too big to scan (or with
        # scanning off) has nothing to wait for and goes straight to its storage.
        cap = self.scan_max_bytes()
        hold = provider.kind != "local" and scanning and not (cap and size > cap)
        skip_scan = provider.kind != "local" and scanning and bool(cap and size > cap)

        dedup_source = await self._dedup_source(checksum) if storage == "local" else None

        # The record is saved on its own, step by step: an API call's transaction must not stay open while a
        # large file is being stored, and the janitor (tasks/uploads.py) has to see an upload that never
        # finished. In a hook it stays part of the write that fired it.
        own = not arc.relay.in_write_transaction()
        row = await arc.relay.save(
            "filerfile",
            {
                "file_id": file_id,
                "storage": storage,
                "storage_key": storage_key,
                "original_filename": filename[:255],  # the column's length: a longer name must not fail the upload
                "content_type": content_type,
                "size_bytes": size,
                "checksum": checksum,
                "private": private,
                "path": normalized_path,
                "status": "uploading",
            },
            output=arc.relay.all_columns("filerfile"),
            new_transaction=own,
        )
        try:
            final_status = None
            if dedup_source is not None:
                try:
                    await provider.link_or_copy(dedup_source["storage_key"], storage_key)
                    final_status = self._inherit_status(dedup_source["status"], private=private)
                except OSError:
                    final_status = None
            if final_status is None and hold:
                await _quarantine.hold(source, storage_key, content_type, filename)
                final_status = "pending"
            elif final_status is None:
                await source.put(provider, storage_key, content_type, filename)
                final_status = "pending" if scanning and not skip_scan else "skipped"
            row = await arc.relay.save(
                "filerfile",
                {"id": row["id"], "status": final_status},
                output=arc.relay.all_columns("filerfile"),
                new_transaction=own,
            )
        except BaseException:
            # Shielded: a cancelled request (the client went away while the file was being stored) must still
            # take back the row and whatever was stored.
            await asyncio.shield(self._abandon_upload(provider, storage_key, row["id"], own))
            raise
        if final_status == "pending":
            arc.relay.enqueue(_scan, row["id"])
        return row

    async def _abandon_upload(self, provider: Any, storage_key: str, row_id: Any, own: bool) -> None:
        """Undo a failed upload: delete what was stored under `storage_key` and the `uploading` row. Each step
        is attempted whatever the other does; what cannot be undone here is left for the janitor
        (tasks/uploads.py: a row stuck in `uploading`), and logged."""
        try:
            await provider.delete(storage_key)
            await _quarantine.drop(storage_key)
        except Exception:  # noqa: BLE001 - best effort; the janitor repeats it
            _logger.warning("could not remove %s after a failed upload", storage_key, exc_info=True)
        try:
            await arc.relay.sql(
                'DELETE FROM "filerfile" WHERE id = $1 AND status = $2', row_id, "uploading", new_transaction=own
            )
        except Exception:  # noqa: BLE001 - best effort; the janitor repeats it
            _logger.warning("could not remove the upload record %s", row_id, exc_info=True)

    async def _dedup_source(self, checksum: str) -> dict | None:
        """Verdict priority: an infected row wins outright (a scanner-
        signature update can flip old verdicts, so infected-anywhere means
        infected-everywhere for these exact bytes), otherwise the most
        recently seen clean/skipped/pending row. 'deleted' rows are never
        sources — the purge job could unlink one mid-race. 'uploading' rows
        are never sources either: their bytes may not be stored yet."""
        infected = await arc.relay.get(
            "filerfile",
            {"checksum": checksum, "storage": "local", "status": "infected"},
            arc.relay.all_columns("filerfile"),
        )
        if infected is not None:
            return infected
        rows = await arc.relay.list(
            "filerfile",
            fields=arc.relay.all_columns("filerfile"),
            filters={
                "checksum": checksum,
                "storage": "local",
                "status": {"in": ["clean", "skipped", "pending"]},
            },
            order_by=["-created_at"],
            limit=1,
        )
        return rows[0] if rows else None

    def _inherit_status(self, source_status: str, *, private: bool) -> str:
        if source_status == "infected":
            return "infected"
        if source_status == "clean":
            return "clean"
        if source_status == "skipped":
            # 'skipped' only carries over if THIS upload's own policy would
            # also skip — "never scanned" can't be inherited past a policy
            # that now demands scanning (docs §6's table).
            return "skipped" if not self.scan_enabled(private=private) else "pending"
        return "pending"  # source itself hasn't resolved yet — scan independently

    # ------------------------------------------------------------------ #
    # Read primitives
    # ------------------------------------------------------------------ #
    async def get_file(self, file_id: str) -> dict | None:
        return await arc.relay.get("filerfile", {"file_id": file_id}, arc.relay.all_columns("filerfile"))

    def may_read(self, row: dict) -> bool:
        """Whether whoever this code runs for may read the file `row` (from `get_file`) on that alone: a public file, their
        own upload, or anything for a Superuser and for code that runs for nobody (a scheduled job, the terminal). A
        private file may also be shown to others by a record that holds it; only the code that read it can know that."""
        ctx = arc.relay.context()
        if not row["private"] or "Superuser" in ctx.roles or (ctx.user is None and ctx.request_id is None):
            return True
        return ctx.user is not None and row["created_by"] == ctx.user

    async def read_file(self, file_id: str, *, max_bytes: int | None = None) -> tuple[dict, bytes]:
        """The row of a file and its whole content, from whichever storage holds it. For code that needs the bytes (an
        email attachment): it does not ask who for (see `may_read`). 404 for a file that is not there or can't be served
        yet, 413 for one larger than `max_bytes`."""
        from filer import storages as _storages

        row = await self.get_file(file_id)
        if row is None or row["status"] not in ("clean", "skipped"):
            arc.relay.throw("File not found.", status=404, code="not_found")
        if max_bytes is not None and row["size_bytes"] > max_bytes:
            arc.relay.throw("This file is too large.", status=413, code="file_too_large")
        try:
            storage = await _storages.provider(row["storage"])
        except _storages.UnknownStorage:
            arc.relay.throw("File storage is temporarily unavailable. Try again shortly.", status=503, code="storage_unavailable")
        try:
            return row, await storage.read(row["storage_key"])
        except FileNotFoundError:
            arc.relay.throw("File not found.", status=404, code="not_found")

    def _url_for(self, row: dict, ttl_seconds: int | None = None, *, one_time: bool = False) -> str:
        from filer.tokens import sign

        uri = f"/files/{row['file_id']}"
        if not row["private"]:
            return uri
        ttl = ttl_seconds or self.default_link_ttl_seconds()
        expires = int(time.time()) + ttl
        scheme = self.url_signing_scheme()
        if not one_time:
            sig = sign(uri, expires, self._signing_secret(), scheme=scheme)
            return f"{uri}?exp={expires}&sig={sig}"
        # A one-time link carries a random id (`ot`) that the signature covers, so it can't be removed, swapped
        # or added to another link. ARC records the first use of that id (`claim_one_time`).
        nonce = secrets.token_hex(12)
        sig = sign(one_time_subject(row["file_id"], nonce), expires, self._signing_secret(), scheme=scheme)
        return f"{uri}?exp={expires}&sig={sig}&ot={nonce}"

    def links_one_time_default(self) -> bool:
        """Whether a private link made by `sign_url` is one-time unless the caller says otherwise."""
        return bool(arc.settings.get(LINKS_ONE_TIME_KEY))

    def one_time_mode(self) -> str:
        """`bound` (the first client to open a one-time link may open it again until it expires, so a video can seek
        and resume) or `strict` (the link answers exactly one request)."""
        mode = str(arc.settings.get(ONE_TIME_MODE_KEY) or "bound").strip().lower()
        if mode not in ONE_TIME_MODES:
            raise RuntimeError(f"{ONE_TIME_MODE_KEY} is {mode!r}: it must be one of {sorted(ONE_TIME_MODES)}")
        return mode

    def _redix_for_one_time(self) -> Any:
        """The redix plugin's client, or a 503 that says one-time links need it. One-time links are only ever made
        or accepted when their use can be recorded; without Redis they are refused, never served as ordinary links."""
        redix = getattr(arc, "redix", None)
        if redix is None or not redix.is_open:
            arc.relay.throw(
                "One-time links are not available right now.",
                status=503,
                code="one_time_unavailable",
            )
        return redix

    async def claim_one_time(self, nonce: str, client: str, expires: int) -> bool:
        """Use up a one-time link. True for the first request to present `nonce`, recorded in Redis together with who
        made it (`client`) and kept until the link expires (Redis removes it by itself). Later requests get True only
        in `bound` mode and only from that same client. Atomic: `SET ... NX` lets exactly one of two simultaneous
        requests be first. If Redis can't be reached the answer is 503, never "allowed".

        Redis here keeps data on disk only by periodic snapshots unless it is set up with `appendonly yes`: a crash can
        forget the last few minutes of claims, so a link used just before it could be opened once more."""
        redix = self._redix_for_one_time()
        key = f"filer:ot:{nonce}"
        ttl = max(1, expires - int(time.time()))
        try:
            if await redix.set(key, client, ex=ttl, nx=True):
                return True
            if self.one_time_mode() == "strict":
                return False
            earlier = await redix.get(key)
        except (OSError, RuntimeError, TimeoutError) as exc:
            _log_redis_failure(exc)
            arc.relay.throw("One-time links are unavailable right now.", status=503, code="one_time_unavailable")
        except Exception as exc:  # noqa: BLE001 - redis-py's own errors (connection, timeout, response) all mean "can't tell"
            if type(exc).__module__.split(".")[0] != "redis":
                raise
            _log_redis_failure(exc)
            arc.relay.throw("One-time links are unavailable right now.", status=503, code="one_time_unavailable")
        if earlier is None:  # expired between the two calls: the link is over
            return False
        earlier_text = earlier.decode() if isinstance(earlier, bytes) else str(earlier)
        return hmac.compare_digest(earlier_text, client)

    def public_url(self) -> str:
        """This site's own address (`https://arc.example.com`), for a link that leaves the site. The `filer_public_url`
        setting, else the authn plugin's `authn_public_url`, else "" (links stay relative to the site)."""
        configured = str(arc.settings.get(PUBLIC_URL_KEY) or "").strip()
        if configured:
            return configured.rstrip("/")
        authn = getattr(arc, "authn", None)
        return str((authn.public_url() if authn is not None else "") or "").rstrip("/")

    async def sign_url(
        self,
        file_id: str,
        *,
        ttl_seconds: int | None = None,
        one_time: bool | None = None,
        storage_link: bool = False,
        disposition: str = "inline",
    ) -> str:
        """The URL a client opens to get this file: a full address, ready to hand out. It is ALWAYS this site's own
        link (`<public url>/files/<id>?exp=..&sig=..`); ARC checks it and, for a storage that serves downloads
        itself (S3, Crate), sends the browser on to the storage with a 302, so ARC carries no bytes. A PUBLIC file's
        link is the plain `<public url>/files/<id>`: permanent, never one-time.

        * `one_time=True` makes a private link that works for one client only: the first to open it uses it up
          (`filer_one_time_mode`: `bound` lets that same client open it again until it expires, so a video can seek
          and resume; `strict` answers exactly one request). Later requests, or another client, get 410. Default:
          the `filer_links_one_time` setting. Not served by nginx's own `secure_link` check, which can't keep state:
          these links must reach ARC. They need Redis or Valkey (the optional redix plugin): without it, or while it
          does not answer, `sign_url` refuses (503 `one_time_unavailable`) instead of making a link that could be
          used twice, and a one-time link that is opened while it is down gets 503 too.
        * `storage_link=True` instead returns the storage's own temporary link, skipping ARC (and its checks, and
          one-time use) when the file's storage redirects. `disposition` (`inline` or `attachment`) applies to it.

        The address comes from `filer_public_url`, else `authn_public_url`; with neither set the link is relative to
        the site (`/files/...`). Not found (404) for a file that does not exist or can't be served yet (still being
        scanned, infected, deleted)."""
        row = await arc.relay.get(
            "filerfile", {"file_id": file_id}, arc.relay.all_columns("filerfile")
        )
        if row is None or row["status"] not in ("clean", "skipped"):
            arc.relay.throw("File not found.", status=404, code="not_found")
        ttl = ttl_seconds or self.default_link_ttl_seconds()

        from filer import storages as _storages

        if storage_link and row["private"] and row["storage"] != _storages.LOCAL:
            try:
                storage = await _storages.provider(row["storage"])
            except _storages.UnknownStorage:
                storage = None
            if storage is not None:
                link = await storage.redirect_url(
                    row["storage_key"],
                    row["size_bytes"],
                    content_type=row["content_type"],
                    content_disposition=disposition,
                    expires=ttl,
                )
                if link:
                    return link
        once = self.links_one_time_default() if one_time is None else one_time
        if once and row["private"]:
            # refuse (503) when the use can't be recorded: Redis not installed or not open, or not answering now
            if not (await self._redix_for_one_time().health()).get("ok"):
                arc.relay.throw("One-time links are unavailable right now.", status=503, code="one_time_unavailable")
        return f"{self.public_url()}{self._url_for(row, ttl, one_time=once)}"

    async def attach_urls(self, rows: list[dict], *, table: str) -> list[dict]:
        """One batch `filerfile` query regardless of row/file count, then
        pure computation (an MD5 per URL) — see docs §8. A `FILE` field
        becomes its URL directly (a string, or None if unservable); a
        `MULTIFILE` entry becomes {label, url}."""
        fields = _FILE_FIELDS.get(table, {})
        if not fields or not rows:
            return rows

        ids: set[str] = set()
        for row in rows:
            _collect(row, fields, ids)
        if not ids:
            return rows

        # limit=None: this must resolve metadata for EVERY id in `ids`, not
        # just the first DEFAULT_LIST_LIMIT of them — the batch is already
        # bounded by however many distinct file references `rows` (the
        # caller's own, separately-limited fetch) actually contained.
        meta = {
            m["file_id"]: m
            for m in await arc.relay.list(
                "filerfile",
                filters={"file_id": {"in": list(ids)}},
                fields=["file_id", "private", "status"],
                limit=None,
            )
        }

        def _url(fid: str) -> str | None:
            m = meta.get(fid)
            servable = m is not None and m["status"] in ("clean", "skipped")
            return self._url_for(m) if servable else None

        out = []
        for row in rows:
            row = dict(row)
            for name, kind in fields.items():
                val = row.get(name)
                if not val:
                    continue
                if kind == "FILE":
                    row[name] = _url(val)
                else:  # MULTIFILE
                    row[name] = [{"label": e.get("label"), "url": _url(e["fileid"])} for e in val]
            out.append(row)
        return out

    def url(self, field: str, *, ttl_seconds: int | None = None) -> "_UrlResolver":
        """Marker for arc.relay.list()/get()'s `fields=[...]` — resolves a
        FILE/MULTIFILE column to a signed URL (or, for MULTIFILE, a list
        of {label, url}) after the row fetch:

            await arc.relay.list("employee",
                fields=["full_name", arc.filer.url("profile_photo")])

        A bare field name in `fields` (no arc.filer.url(...)) still
        returns the raw stored value (file_id, or the raw
        [{label,fileid}] array) unchanged — this is opt-in per field, per
        call site. Batched via relay.resolvers.FieldResolver: one extra
        `filerfile` query total per list()/get() call, never one per row
        (see _UrlResolver.prepare() below)."""
        return _UrlResolver(field=field, provider=self, ttl_seconds=ttl_seconds)

    async def delete(self, file_id: str) -> None:
        row = await arc.relay.get(
            "filerfile", {"file_id": file_id}, ["id", "status"]
        )
        if row is None or row["status"] == "deleted":
            return
        await arc.relay.save(
            "filerfile", {"id": row["id"], "status": "deleted", "deleted_at": arc.tz.utcnow()}
        )

    # ------------------------------------------------------------------ #
    # FILE/MULTIFILE discovery — automatic, via the schema registry (docs
    # §4). No per-plugin registration call: filer sweeps every schema
    # already registered at its own register() time, then subscribes to
    # pgdb.on_schema_registered for everything registered afterward
    # (schemas AND patches — a FILE/MULTIFILE field can arrive via either).
    # ------------------------------------------------------------------ #
    def _maybe_watch(self, table: str) -> None:
        pgdb = self._kernel.get("pgdb")
        schema = pgdb.schema(table)
        fields = {f.name: f.type for f in schema.fields if f.type in ("FILE", "MULTIFILE")}
        if not fields:
            return
        _FILE_FIELDS[table] = fields
        relay = self._kernel.get("relay")
        relay.add_hook(table, "validate", _validate_file_fields)
        relay.add_hook(table, "after_delete", _reap_after_delete)
        relay.add_hook(table, "after_save", _reap_after_save)


async def _validate_file_fields(ctx: Any) -> None:
    """Rejects a malformed FILE/MULTIFILE value with a proper 400 BEFORE
    the write happens — added after a hand-typed MULTIFILE JSON textarea
    value (admin-desk's FieldInput.tsx only checks "is this a JSON array",
    not each element's shape) reached _reap_after_save's _collect() as a
    raw AttributeError, which Gateway can only turn into a generic 500
    (it special-cases HTTPError/RelayError, nothing else). Only checks
    fields actually present in ctx.payload — an untouched field on this
    write isn't re-validated just because the row happens to carry one
    (that's _collect's job to survive gracefully, not this hook's job to
    police retroactively)."""
    fields = _FILE_FIELDS.get(ctx.table, {})
    for name, kind in fields.items():
        if name not in ctx.payload:
            continue
        val = ctx.payload[name]
        if not val:
            continue
        if kind == "FILE":
            if not isinstance(val, str):
                arc.relay.throw(
                    f"{name}: must be a file_id string, got {type(val).__name__}.",
                    code="invalid_file_value",
                )
        else:  # MULTIFILE
            if not isinstance(val, list):
                arc.relay.throw(
                    f'{name}: must be a JSON array of {{"label", "fileid"}} objects, '
                    f"got {type(val).__name__}.",
                    code="invalid_multifile_value",
                )
            for i, entry in enumerate(val):
                if not isinstance(entry, dict) or not entry.get("fileid"):
                    arc.relay.throw(
                        f"{name}[{i}]: must be an object with a 'fileid' key, "
                        f"got {entry!r}.",
                        code="invalid_multifile_entry",
                    )


def _collect(row: dict | None, fields: dict[str, str], into: set[str]) -> None:
    """Defensive on purpose, independent of _validate_file_fields above:
    this runs from after_delete/after_save against whatever is ALREADY
    persisted (ctx.old/ctx.new), which can predate this validation (older
    rows, a direct DB write, a future bug) — a malformed entry here should
    never crash a cleanup hook, just get skipped rather than reaped."""
    if row is None:
        return
    for name, kind in fields.items():
        val = row.get(name)
        if not val:
            continue
        if kind == "FILE":
            if isinstance(val, str):
                into.add(val)
        else:  # MULTIFILE
            if not isinstance(val, list):
                continue
            for entry in val:
                if not isinstance(entry, dict):
                    continue
                fid = entry.get("fileid")
                if fid:
                    into.add(str(fid))


@dataclass
class _UrlResolver(FieldResolver):
    """arc.filer.url(field)'s FieldResolver — see FilerProvider.url() and
    relay.resolvers for the prepare()/resolve() contract this fulfills.
    Handles both shapes filer ever stores: a bare file_id string (FILE)
    or a [{label, fileid}] array (MULTIFILE) — dispatched at runtime by
    the raw value's own shape, same as attach_urls() above does."""

    field: str
    provider: "FilerProvider"
    ttl_seconds: int | None = None

    async def prepare(self, raw_values: list[Any]) -> dict[str, dict]:
        ids: set[str] = set()
        for val in raw_values:
            if not val:
                continue
            if isinstance(val, list):
                ids.update(entry["fileid"] for entry in val if entry.get("fileid"))
            else:
                ids.add(str(val))
        if not ids:
            return {}
        # limit=None — same reasoning as _resolve_urls above: must resolve
        # every id this batch was given, already bounded by `ids` itself.
        rows = await arc.relay.list(
            "filerfile",
            filters={"file_id": {"in": list(ids)}},
            fields=["file_id", "private", "status"],
            limit=None,
        )
        return {row["file_id"]: row for row in rows}

    def resolve(self, raw_value: Any, context: dict[str, dict]) -> Any:
        if not raw_value:
            return None

        def _url(file_id: str) -> str | None:
            meta = context.get(file_id)
            if meta is None or meta["status"] not in ("clean", "skipped"):
                return None
            return self.provider._url_for(meta, self.ttl_seconds)

        if isinstance(raw_value, list):
            return [
                {"label": entry.get("label"), "url": _url(entry["fileid"])} for entry in raw_value
            ]
        return _url(str(raw_value))


async def _reap_after_delete(ctx: Any) -> None:
    fields = _FILE_FIELDS.get(ctx.table, {})
    ids: set[str] = set()
    _collect(ctx.old, fields, ids)
    for file_id in ids:
        arc.relay.enqueue(_mark_deleted, file_id)


async def _reap_after_save(ctx: Any) -> None:
    # Handles a FILE/MULTIFILE value CHANGING, not just the row being
    # deleted — e.g. employee.resume swapped from file A to file B: A
    # must be reaped, B must NOT be (it's the row's current file now).
    fields = _FILE_FIELDS.get(ctx.table, {})
    before, after = set(), set()
    _collect(ctx.old, fields, before)
    _collect(ctx.new, fields, after)
    for file_id in before - after:
        arc.relay.enqueue(_mark_deleted, file_id)


async def _mark_deleted(file_id: str) -> None:
    row = await arc.relay.get("filerfile", {"file_id": file_id}, ["id", "status"])
    if row is not None and row["status"] != "deleted":
        await arc.relay.save(
            "filerfile", {"id": row["id"], "status": "deleted", "deleted_at": arc.tz.utcnow()}
        )


async def _decide(row_id: Any, status: str) -> bool:
    """Record a scan's outcome - but only on a file that is still `pending`. Scans overlap (the upload's own job
    and a later rescan can both be running) and take a while: a file the user deleted meanwhile must stay
    deleted, and a verdict already recorded must not be overwritten. True when this call decided it.

    Saved at once (new_transaction), like every step of a scan: the held file is moved or deleted right after,
    which a rollback could not undo."""
    if status == "deleted":
        sql = 'UPDATE "filerfile" SET status = $1, deleted_at = $3 WHERE id = $2 AND status = $4 RETURNING id'
        rows = await arc.relay.sql(sql, status, row_id, arc.tz.utcnow(), "pending", new_transaction=True)
    else:
        rows = await arc.relay.sql(
            'UPDATE "filerfile" SET status = $1 WHERE id = $2 AND status = $3 RETURNING id',
            status,
            row_id,
            "pending",
            new_transaction=True,
        )
    return bool(rows)


async def _scan(filerfile_id: str) -> None:
    """The scan job for one file: stream it to ClamAV and record the verdict.

    A file is downloadable only once its status is `clean` or `skipped` (the serve endpoint says 404 to anything
    else), so a file nobody has scanned is never served as clean:

      * scanning has since been switched off for it -> `skipped`;
      * it is over `filer_scan_max_bytes` (what clamd can take: its `StreamMaxLength`), or clamd itself says the
        stream is too big -> `skipped` (it was NOT scanned, and is not called clean);
      * clamd cannot be reached, or answers with an error -> the file stays `pending` and this job ends quietly:
        `rescan_pending_files` (tasks/uploads.py) offers it again every few minutes until clamd is back, and the
        admin's antivirus status shows the backlog;
      * its bytes are missing -> the record is marked `deleted`.
    Already-decided files (a duplicate job, a rescan) are left alone.

    A file for a REMOTE storage is waiting in quarantine on this server (filer/quarantine.py): it is scanned there,
    and only a verdict that lets it be served sends it on to its storage (`_release`). An infected one is removed
    and never leaves the server. If sending it fails it stays `pending` and the next rescan tries again."""
    from filer import storages as _storages
    from filer.providers import stream_chunk_bytes

    row = await arc.relay.get(
        "filerfile",
        filerfile_id,
        ["id", "file_id", "private", "storage", "storage_key", "size_bytes", "status", "original_filename", "content_type"],
    )
    if row is None or row["status"] != "pending":
        return
    try:
        stored = await _storages.provider(row["storage"])
    except _storages.UnknownStorage:
        _logger.warning("%s is in storage '%s', which no longer exists: left pending", row["file_id"], row["storage"])
        return
    held = await _quarantine.path_of(row["storage_key"]) if stored.kind != "local" else None
    filer = arc.filer

    async def decide(verdict: str) -> None:
        """Record the verdict; for a held file, first send it on (or drop it, if infected)."""
        if held is None or verdict == "deleted":
            await _decide(row["id"], verdict)
            if held is not None:
                await _quarantine.drop(row["storage_key"])
            return
        if verdict == "infected":
            if await _decide(row["id"], "infected"):
                await _quarantine.drop(row["storage_key"])  # it never reaches its storage
            return
        await _release(row, stored, held, verdict)

    if not filer.scan_enabled(private=row["private"]):
        await decide("skipped")
        return
    cap = filer.scan_max_bytes()
    if cap and row["size_bytes"] > cap:
        _logger.info("%s is %d bytes, over the scan limit of %d: marked skipped, not scanned", row["file_id"], row["size_bytes"], cap)
        await decide("skipped")
        return

    socket_path, timeout = filer.clamav_socket(), filer.scan_timeout_seconds()  # settings: read on the loop
    source = _quarantine.chunks(held, stream_chunk_bytes()) if held is not None else stored.read_stream(row["storage_key"])
    try:
        result = await _clamd.scan_stream(socket_path, source, timeout=timeout)
    except FileNotFoundError:
        _logger.warning("%s is missing from %s storage: its record is marked deleted", row["file_id"], row["storage"])
        await decide("deleted")
        return
    except _clamd.ClamdError as exc:
        _logger.warning("scan of %s deferred, it stays pending: %s", row["file_id"], exc)
        return
    if result.verdict == "too_large":
        _logger.info("clamd refused %s as over its stream limit: marked skipped, not scanned", row["file_id"])
        await decide("skipped")
        return
    await decide("infected" if result.infected else "clean")


async def _release(row: dict, stored: Any, held: Any, verdict: str) -> None:
    """Send a quarantined file that may be served (`clean` or `skipped`) on to its storage, then record the verdict.

    The row is claimed first (`pending` -> `uploading`, which only one job can win), so two jobs never send the same
    file; the claim is given back if sending fails, so the next rescan tries again, and the held file stays."""
    claimed = await arc.relay.sql(
        'UPDATE "filerfile" SET status = $1 WHERE id = $2 AND status = $3 RETURNING id',
        "uploading",
        row["id"],
        "pending",
        new_transaction=True,
    )
    if not claimed:
        return  # another job has it, or it was deleted meanwhile
    try:
        await stored.save_file(
            row["storage_key"],
            held,
            size=row["size_bytes"],
            content_type=row["content_type"],
            filename=row["original_filename"],
        )
    except Exception:  # noqa: BLE001 - whatever stopped it, the file stays in quarantine and goes back to pending
        _logger.warning("could not send %s to storage '%s': it stays pending", row["file_id"], row["storage"], exc_info=True)
        await arc.relay.sql(
            'UPDATE "filerfile" SET status = $1 WHERE id = $2 AND status = $3',
            "pending",
            row["id"],
            "uploading",
            new_transaction=True,
        )
        return
    await arc.relay.sql(
        'UPDATE "filerfile" SET status = $1 WHERE id = $2 AND status = $3',
        verdict,
        row["id"],
        "uploading",
        new_transaction=True,
    )
    await _quarantine.drop(row["storage_key"])


async def _clamd_scan(content: bytes) -> bool:
    """True if ClamAV's INSTREAM command flags `content` as infected (the whole of it in memory: kept for callers
    that already hold bytes; `_scan` streams). Raises `filer.clamd.ClamdError` when clamd gives no verdict,
    including when `content` is over its stream limit."""

    async def pieces():
        yield content

    sock_path, timeout = arc.filer.clamav_socket(), arc.filer.scan_timeout_seconds()  # settings: on the loop
    result = await _clamd.scan_stream(sock_path, pieces(), timeout=timeout)
    if result.verdict == "too_large":
        raise _clamd.ClamdError("the content is over clamd's stream limit: it was not scanned")
    return result.infected


async def _clamd_ping(socket_path: str) -> bool:
    """clamd's `PING` command — the actual connectivity check
    (antivirus_status() below). Deliberately NOT `VERSION`: some clamd
    configs disable it outright (`EnableVersionCommand false` in
    clamd.conf, confirmed against a real local install — VERSION returns
    the literal string "COMMAND UNAVAILABLE" there, which an earlier cut
    of this function mistook for "not connected" even though the daemon
    was up and scanning fine). PING has no such opt-out; it's always
    available whenever clamd is actually reachable."""
    return await _clamd.command(socket_path, b"PING") == "PONG"


async def _clamd_version(socket_path: str) -> str | None:
    """Best-effort only — VERSION is disabled in some clamd configs (see
    _clamd_ping's docstring); a refusal here must never be read as "not
    connected", only as "version unknown"."""
    reply = await _clamd.command(socket_path, b"VERSION")
    return None if "UNAVAILABLE" in reply.upper() else reply


def _ensure_scaffold(root: Path) -> None:
    # closed to other users on the machine (0750); an existing folder keeps its mode (`arc doctor --fix`)
    permissions.create_private_dir(root, permissions.SHARED_DIR_MODE)
    for sub in ("public", "private"):
        d = root / sub
        permissions.create_private_dir(d, permissions.SHARED_DIR_MODE)
        (d / ".gitkeep").touch(exist_ok=True)


def _ensure_signing_secret(kernel: Any) -> None:
    """Generates filer_signing_secret ONCE, here at boot — not lazily on
    the first signed URL (FilerProvider._signing_secret's old shape).

    A lazy read-then-write on the request path races across every
    Granian worker PROCESS on a fresh install: each one misses, generates
    a DIFFERENT secret, and writes it — last writer wins, and every URL
    ANY earlier worker already signed becomes permanently unverifiable (a
    403 that looks like an ordinary link expiry, not a config bug).
    Moving the read-then-write to register() alone isn't enough by
    itself, though — N worker processes still boot roughly
    simultaneously, so the check-then-write itself needs a real
    cross-process lock, not just an earlier place in the code to run it.

    flock() on a dedicated lock file, not a Postgres advisory lock
    (pgdb.migrate.migration_lock's own pattern, the precedent this
    otherwise follows): register() runs synchronously, and there's no
    guarantee pgdb's pool is open yet at this exact point in boot, so
    there's no connection available to lock against here."""
    if kernel.settings.get(SIGNING_SECRET_KEY, reveal=True):
        return

    import fcntl

    lock_path = kernel.settings.arc_dir / "filer_signing_secret.lock"
    with open(lock_path, "a+") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        try:
            # Re-check under the lock — another worker may have already
            # generated and written one while this process waited for it.
            if not kernel.settings.get(SIGNING_SECRET_KEY, reveal=True):
                kernel.settings.set(SIGNING_SECRET_KEY, secrets.token_urlsafe(32), secret=True)
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def register(kernel: Any) -> None:
    # Typed declare (matching authn/gateway's own adoption of this,
    # arc/arc/settings.py's declare()) — every FilerProvider settings
    # method below reads an already-coerced, already-defaulted value
    # instead of hand-parsing a raw string, and a bad value (e.g.
    # filer_purge_after_days set to "a month") now fails at arc.boot()
    # naming the setting, instead of surfacing wherever the purge task
    # first runs. allowed_content_types stays untyped: it's a
    # comma-separated SET, and declare()'s `type` only covers
    # int/float/bool/str, no collection support (filer/content_types.py parses it).
    kernel.settings.declare(
        LOCAL_ROOT_KEY,
        type=str,
        doc="The folder on this server where uploaded files are kept when storage is `local`. If empty, ARC uses a "
        "`files` folder inside the project. Changed on the server only (`arc settings set filer_local_root <folder>`): "
        "ARC serves any file inside it, so it must not be repointable from the admin console.",
        operator_only=True,
        applies="restart",
    )
    kernel.settings.declare(
        DEFAULT_STORAGE_KEY, default=DEFAULT_STORAGE,
        type=str,
        doc="Where uploaded files are kept: `local` (a folder on this server), `s3` (an Amazon S3 bucket or a "
        "service that works like it) or `crate` (a Crate file server). Or the title of a storage made on the Files, "
        "Storage page (for example `contracts-vault`).",
    )
    kernel.settings.declare(
        ALLOWED_CONTENT_TYPES_KEY,
        default=_content_types.DEFAULT_ALLOWED_CONTENT_TYPES,
        type=str,
        doc="The only kinds of file that may be uploaded, as a comma-separated list of file types (MIME types) such "
        "as `image/png,application/pdf`. Exact types only: there are no wildcards, so `image/*` allows nothing. Until "
        "you change it, it is the usual pictures, documents, spreadsheets, presentations, text and CSV files and zip "
        "archives, and nothing that can be run or opened as a web page (no scripts, HTML, SVG or programs, and not the "
        "catch-all `application/octet-stream`). Your list replaces it. A file of any other type is refused with "
        "`content_type_not_allowed`. If you EMPTY the list, no file is allowed at all: every upload is refused as an "
        "unallowed file type. It applies to every upload, including the files ARC makes itself, such as data exports "
        "(`text/csv`, and the Excel type).",
    )
    kernel.settings.declare(
        MAX_UPLOAD_BYTES_KEY, type=int, default=DEFAULT_MAX_UPLOAD_BYTES,
        doc="The biggest single file a user may upload, in bytes (default 1 GiB, which is 1073741824). Bigger files "
        "are refused. Empty or 0 means the most ARC can record for one file, about 2 GiB. The request limit "
        "`filer_max_upload_request_bytes` must be a little above this, and it only changes after a restart."
    )
    kernel.settings.declare(
        SCAN_PUBLIC_KEY, type=bool, default=False,
        doc="Scan public uploads for viruses with ClamAV before keeping them. ClamAV must be installed and "
        "`filer_clamav_socket` must point at it. Off by default."
    )
    kernel.settings.declare(
        SCAN_PRIVATE_KEY, type=bool, default=False,
        doc="Scan private uploads for viruses with ClamAV before keeping them. ClamAV must be installed and "
        "`filer_clamav_socket` must point at it. Off by default."
    )
    kernel.settings.declare(
        ALLOW_PUBLIC_UPLOADS_KEY, type=bool, default=True,
        doc="Whether anyone may upload a file as public. A public file can be opened by anybody who has its link, "
        "without signing in, from this site's own address. When this is off, every upload is private (reachable "
        "only through a short-lived signed link) and an upload that asks for public is refused with the error "
        "`public_upload_disabled`, whoever is asking; a file cannot be switched to public either. Files that are "
        "already public stay public and keep working. On by default.",
    )
    kernel.settings.declare(
        VERIFY_CONTENT_TYPE_KEY, type=bool, default=True,
        doc="Check that an uploaded file really is the kind of file it says it is, by looking at its first bytes. "
        "The type an upload names (`image/png`, `application/pdf`, ...) is only what the sender wrote: with this on, a "
        "file declared as a picture, a PDF, a ZIP or an Office document must start the way that format starts, and a "
        "program (Windows, Linux or macOS executable) may not be sent as anything but a program or a plain binary. "
        "Types that cannot be told from their first bytes (text, CSV, JSON, SVG, old Office files) are not checked. "
        "A file that fails is refused with `content_type_mismatch`. On by default; turn it off only if honest "
        "uploads are being refused.",
    )
    kernel.settings.declare(
        CLAMAV_SOCKET_KEY, default=DEFAULT_CLAMAV_SOCKET,
        type=str,
        doc="Where the ClamAV virus scanner listens on this server (the path of its socket file). Used only when "
        "virus scanning is turned on for uploads.",
    )
    kernel.settings.declare(
        PURGE_AFTER_DAYS_KEY,
        type=int,
        default=DEFAULT_PURGE_AFTER_DAYS,
        doc="How many days a deleted file stays in the trash before it is removed for good.",
    )
    kernel.settings.declare(
        ORPHAN_GRACE_HOURS_KEY,
        type=int,
        default=DEFAULT_ORPHAN_GRACE_HOURS,
        doc="How many hours old a file must be before the nightly cleanup may move it to the trash because nothing "
        "uses it. Files are uploaded first and attached to their record afterwards, so a new file that nothing uses "
        "yet is normal; this keeps the cleanup from taking it.",
    )
    kernel.settings.declare(
        DEFAULT_LINK_TTL_KEY,
        type=int,
        default=DEFAULT_LINK_TTL_SECONDS,
        doc="How many seconds a download link made by the file manager works before it expires.",
    )
    kernel.settings.declare(
        PUBLIC_URL_KEY,
        default="",
        type=str,
        doc="This site's public address (`https://arc.example.com`), put in front of a download link that has to work "
        "outside the site, as `arc.filer.sign_url()` makes. If empty, `authn_public_url` is used; with neither, the "
        "link is relative to the site (`/files/...`).",
    )
    kernel.settings.declare(
        LINKS_ONE_TIME_KEY,
        type=bool,
        default=False,
        doc="Whether a private download link made by `arc.filer.sign_url()` works for one client only, unless the "
        "caller asks otherwise. The first client to open it uses it up; see `filer_one_time_mode`.",
    )
    kernel.settings.declare(
        ONE_TIME_MODE_KEY,
        default="bound",
        type=str,
        doc="How a one-time link is used up: `bound` (the first client to open it may open it again until it "
        "expires, so a video can seek and resume) or `strict` (it answers exactly one request).",
    )
    kernel.settings.declare(
        URL_SIGNING_SCHEME_KEY,
        default="md5",
        type=str,
        doc="How download links are signed: `md5` (the default, needed when nginx checks the links itself with "
        "`secure_link_md5`) or `hmac-sha256` (stronger). Switch to `hmac-sha256` only if nginx does not check "
        "these links, or they will be refused.",
    )
    kernel.settings.declare(
        SIGNING_SECRET_KEY, secret=True,
        type=str,
        doc="A private key used to sign file download links so that nobody can forge one. ARC creates it by itself "
        "the first time it starts. If you change it, download links you already handed out stop working.",
    )
    _ensure_signing_secret(kernel)
    kernel.settings.declare(
        MAX_REQUEST_BODY_BYTES_KEY,
        type=int,
        default=DEFAULT_MAX_REQUEST_BODY_BYTES,
        doc="The biggest request, in bytes (default 60 MB), for upload endpoints that read the whole request into memory "
        "first, such as the employee documents and photo endpoints. It is deliberately small because the server holds "
        "the request in memory. The main file upload (`/files/upload`) does not read it: see "
        "`filer_max_upload_request_bytes`. Restart to apply.",
    )
    kernel.settings.declare(
        MAX_UPLOAD_REQUEST_BYTES_KEY,
        type=int,
        default=DEFAULT_MAX_UPLOAD_REQUEST_BYTES,
        doc="The biggest request the main file upload (`/files/upload`) accepts, in bytes (default 1 GiB plus 4 MiB). "
        "That upload is written to disk as it arrives, so this can be large. It is the outer limit, so keep it a "
        "little above the biggest file you allow (`filer_max_upload_bytes`), by a few megabytes for the form around "
        "the file. Restart to apply; if you raise it, the web server in front (nginx) must be told too: run "
        "`arc deploy prod`.",
        applies="restart",
    )
    kernel.settings.declare(
        STREAM_CHUNK_KB_KEY,
        type=int,
        default=256,
        doc="How many kilobytes of a file ARC reads at a time when it sends a download (default 256, kept between "
        "16 and 4096). Bigger chunks use less processor time when many downloads run at once; smaller ones hold "
        "less memory per download. Takes effect for the next download.",
    )

    kernel.settings.declare(
        SCAN_MAX_BYTES_KEY,
        type=int,
        default=DEFAULT_SCAN_MAX_BYTES,
        doc="The biggest file, in bytes, that is sent to the virus scanner (default 25 MiB, ClamAV's own limit; 0 "
        "means no limit of ours). A bigger file is NOT scanned and is marked `skipped`, which makes it "
        "downloadable. Keep it at or below `StreamMaxLength` in clamd.conf; if you raise that, raise this. Also "
        "set `AlertExceedsMax yes` in clamd.conf so ClamAV never reports an unscanned file as clean.",
    )
    kernel.settings.declare(
        SCAN_TIMEOUT_SECONDS_KEY,
        type=int,
        default=DEFAULT_SCAN_TIMEOUT_SECONDS,
        doc="How many seconds ARC waits for ClamAV at each step of a scan (connecting, sending a piece of the "
        "file, waiting for the verdict). Default 120. A file whose scan times out stays pending and is tried again.",
    )
    kernel.settings.declare(
        UPLOAD_STALE_MINUTES_KEY,
        type=int,
        default=DEFAULT_UPLOAD_STALE_MINUTES,
        doc="How many minutes an upload may stay marked `uploading` (its bytes are being stored) before the cleanup "
        "treats it as abandoned by a crash and removes it. Default 60. Keep it well above the time storing your "
        "biggest file takes.",
    )
    _uploads.declare_settings(kernel)
    kernel.settings.declare(
        "filer_s3_addressing_style", default="auto",
        type=str,
        doc="How ARC builds S3 addresses: `auto` (let the library decide: the right choice for Amazon S3), `path` "
        "(`https://host/bucket/key`: what MinIO and most self-hosted services need) or `virtual` "
        "(`https://bucket.host/key`).",
    )
    kernel.settings.declare(
        "filer_s3_checksum_mode", default="auto",
        type=str,
        doc="Whether ARC adds extra integrity checksums to S3 requests. `auto` (default): yes for Amazon S3, no when "
        "the storage has an endpoint (not Amazon), because many S3-compatible services reject them. `when_supported` forces "
        "them on, `when_required` forces them off.",
    )
    kernel.settings.declare(
        "filer_s3_send_acl", type=bool, default=True,
        doc="Whether ARC marks each S3 object private with an ACL header (default on). Turn it off for services that "
        "refuse ACLs, such as Cloudflare R2 and Backblaze B2, and keep the bucket itself private.",
    )
    kernel.settings.declare(
        "filer_s3_server_side_encryption", default="",
        type=str,
        doc="Ask S3 to encrypt files at rest: empty (the bucket's own default), `AES256`, or `aws:kms`.",
    )
    kernel.settings.declare(
        "filer_s3_sse_kms_key_id", default="",
        type=str,
        doc="The KMS key to use when `filer_s3_server_side_encryption` is `aws:kms`. Empty uses the account's default "
        "S3 key.",
    )
    kernel.settings.declare(
        "filer_s3_part_size_mb", type=int, default=8,
        doc="The size, in megabytes, of each part of a big S3 upload (default 8; kept between 5 and 512). A file "
        "smaller than one part is sent in one request. Memory use is about this times "
        "`filer_s3_upload_concurrency` per upload in progress.",
    )
    kernel.settings.declare(
        "filer_s3_upload_concurrency", type=int, default=4,
        doc="How many parts of one big S3 upload are sent at the same time (default 4, up to 32).",
    )
    kernel.settings.declare(
        "filer_s3_connect_timeout_seconds", type=int, default=10,
        doc="How many seconds ARC waits to connect to S3 (default 10).",
    )
    kernel.settings.declare(
        "filer_s3_read_timeout_seconds", type=int, default=60,
        doc="How many seconds ARC waits for S3 to answer or accept data (default 60).",
    )
    kernel.settings.declare(
        "filer_s3_max_attempts", type=int, default=5,
        doc="How many times ARC tries an S3 request that fails for a reason that may pass (default 5).",
    )

    pgdb = kernel.get("pgdb")
    pgdb.register_model(Path(__file__).parent.parent / "schemas")
    pgdb.register_patches(Path(__file__).parent.parent / "patches")

    relay = kernel.get("relay")
    relay.register_hooks(Path(__file__).parent.parent / "hooks")
    relay.register_api(Path(__file__).parent.parent / "api")
    # The tasks live INSIDE the package (filer/tasks/), unlike hooks/ and api/
    # above which sit at the plugin root. Pointing this at the plugin root
    # found no directory, registered nothing, and left the nightly reconcile
    # (03:00) and purge (04:00) unscheduled for as long as filer existed.
    relay.register_tasks(Path(__file__).parent / "tasks")

    from arc.runtime import find_project_root

    override = kernel.settings.get(LOCAL_ROOT_KEY)
    _ensure_scaffold(Path(override) if override else find_project_root() / "files")

    provider = FilerProvider(kernel)
    max_upload = kernel.settings.get(MAX_UPLOAD_BYTES_KEY)
    request_limit = kernel.settings.get(MAX_UPLOAD_REQUEST_BYTES_KEY)
    if max_upload and request_limit and request_limit < max_upload:
        kernel.advise(
            f"filer: {MAX_UPLOAD_REQUEST_BYTES_KEY} ({request_limit} bytes) is below {MAX_UPLOAD_BYTES_KEY} "
            f"({max_upload} bytes), so an upload near the file limit is refused as too big as a request. Raise "
            f"{MAX_UPLOAD_REQUEST_BYTES_KEY} to at least {max_upload + REQUEST_OVERHEAD_BYTES}."
        )
    from filer import storages as _storages

    # Every storage is kept in memory (filer.storages); a write in any process on this server tells the others.
    arc.events.declare(
        _storages.CHANGED_EVENT,
        doc="A named storage (FilerStorage) was created, changed or deleted. Broadcast to every process on this "
        "server that runs the process bridge; each reads the storages again in the background.",
    )
    _storages._storages.reset()  # a new boot may be on another database (tests boot several): nothing carries over
    _storages._storages.subscribe()
    if kernel.has("gateway"):
        # A storage set to "always redirect" sends images and PDFs straight to the browser: the page policy has to
        # allow that storage's address (images, frames, media), and only that.
        kernel.get("gateway").add_csp_extra(_storages.csp_sources)
    kernel.export(CAPABILITY, provider, requires=["pgdb", "relay"], optional_requires=["gateway"])

    # FILE/MULTIFILE discovery (docs §4) — sweep everything already
    # registered (plugins that loaded before filer), then subscribe for
    # everything registered from here on (schemas AND patches).
    for schema in pgdb.schemas():
        provider._maybe_watch(schema.table)
    pgdb.on_schema_registered(provider._maybe_watch)
