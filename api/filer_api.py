"""filer's HTTP surface — exactly two routes, deliberately (docs
§8: filer has no generic public "sign this file_id for me" endpoint;
a signed URL only ever reaches a client through a business endpoint
that already passed its own role gate).

  * POST /files/upload — authenticated. Needs the raw multipart body,
    which no whitelisted function could access before relay's
    `wants_request` addition (see relay/relay/__init__.py) — this is
    that addition's first, and so far only, real consumer.
  * GET  /files/{file_id} — Guest-reachable at the relay layer (a
    public file must be reachable with no auth at all); the function
    body re-checks `private` itself and validates the signature for
    anything private. This is the "no nginx" dev-mode path — nginx,
    when present, validates the identical signature itself and never
    even proxies most requests here (filer/tokens.py's own docstring).
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import quote

from botocore.exceptions import BotoCoreError, ClientError

import arc
from filer import DEFAULT_MAX_UPLOAD_REQUEST_BYTES, MAX_UPLOAD_REQUEST_BYTES_KEY

_logger = logging.getLogger("arc.filer")


class _DownloadStream:
    """Keep one prefetched chunk and explicitly close the upstream on disconnect.

    A wrapper async generator cannot close an already-open upstream if sending
    headers fails before the wrapper's first iteration. This iterator can.
    """

    def __init__(self, source, first: bytes | None):
        self.source = source
        self.first = first

    def __aiter__(self):
        return self

    async def __anext__(self):
        if self.first is not None:
            first, self.first = self.first, None
            return first
        return await anext(self.source)

    async def aclose(self):
        self.first = None
        await self.source.aclose()

_INLINE_ALLOWLIST = frozenset(
    {"image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf"}
)

# original_filename is whatever the uploader's browser sent as the
# multipart filename= parameter (gateway.multipart._param) — stored
# verbatim, never sanitized on the way in. Two failure modes this closes,
# both confirmed directly against this exact f-string:
#   * CR/LF survive .encode("latin-1") intact — a filename like
#     'a"\r\nSet-Cookie: x=1\r\n' becomes a second header line once this
#     value reaches send_stream's own header encoding.
#   * Any character outside latin-1 (any CJK/Cyrillic name, an emoji)
#     raises UnicodeEncodeError INSIDE send_stream, after
#     http.response.start has already been sent — the download simply
#     breaks for that file, every time.
_DISPOSITION_STRIP_RE = re.compile(r'[\r\n"\\\x00-\x1f\x7f]')


def _content_disposition(filename: str) -> str:
    """RFC 6266: an ASCII-safe `filename` for clients that don't parse
    `filename*`, plus a percent-encoded `filename*=UTF-8''...` for
    everything else — so a non-Latin-1 name still downloads with its real
    name instead of crashing the response. CR/LF/quote/control characters
    are stripped outright rather than escaped: none are legitimate in a
    filename, and any of them ending up in this exact position is a
    header-injection attempt, not a genuine name."""
    cleaned = _DISPOSITION_STRIP_RE.sub("_", filename or "").strip() or "download"
    ascii_name = cleaned.encode("ascii", "replace").decode("ascii")
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(cleaned, safe='')}"

# Computed once, at import time (this module loads during relay
# .register_api() -> filer.register(), by which point filer's own
# settings.declare() calls have already run) — the route's own outer
# ASGI body ceiling, deliberately separate from the live-editable,
# per-file-content MAX_UPLOAD_BYTES_KEY checked inside arc.filer.upload()
# itself. See filer/__init__.py's MAX_UPLOAD_REQUEST_BYTES_KEY docstring (this route STREAMS its body to disk, so its
# ceiling can be large; `filer_max_request_body_bytes` is the small one for bodies held in memory).
_raw_max_body = arc.settings.get(MAX_UPLOAD_REQUEST_BYTES_KEY)
_MAX_REQUEST_BODY_BYTES = int(_raw_max_body) if _raw_max_body else DEFAULT_MAX_UPLOAD_REQUEST_BYTES


def _require_identity(identity):
    if identity is None:
        arc.relay.throw("Authentication required.", status=401, code="unauthorized")
    return identity


def _as_bool(value: bool | str, *, default: bool) -> bool:
    """`private` typically arrives as a query-string arg (multipart POST
    bodies can't carry it — the body IS the file), and relay's kwarg
    merging never coerces query-string values beyond a plain string (no
    type coercion is a documented, known limitation — see relay's own
    _wire_gateway_route docstring). Without this, the STRING "false" is
    truthy in Python and would reach asyncpg's BOOLEAN column encoder as
    a raw str, which it rejects outright rather than silently doing the
    wrong thing — this is what actually surfaced the bug during testing."""
    if isinstance(value, bool):
        return value
    return value.strip().lower() not in ("false", "0", "no", "")


@arc.relay.whitelist(
    methods=["POST"],
    roles=["*"],
    path="/files/upload",
    max_body_bytes=_MAX_REQUEST_BODY_BYTES,
    stream_body=True,
)
async def file_upload(
    request,
    storage: str | None = None,
    private: bool | str = True,
    path: str | None = None,
    identity=None,
) -> dict:
    """Upload one file as multipart/form-data (the part is named `file`).

    The request body is NOT read into memory: it is written to a private spool file as it arrives (hashing it on
    the way), then stored (renamed into place for local storage, an S3 multipart upload for S3). The caller's roles
    are checked before the first byte is read; the content type, the file size and the time the upload takes are
    all checked while it streams, so a refused upload stops early.

    Query parameters: `storage` (the title of a storage, e.g. `local` or `contracts-vault`; default `filer_default_storage`), `private` (default true),
    `path` (the folder to file it under). Returns `file_id`, `status`, `private` and `path`; the file is
    downloadable once its status is `clean` or `skipped`."""
    identity = _require_identity(identity)
    private_bool = _as_bool(private, default=True)
    # Refused before a byte of the body is read: with public uploads off, nobody should have to send up to a
    # gigabyte to be told so. (`_store` checks again where the row is written.)
    arc.filer.require_visibility_allowed(private=private_bool)
    arc.filer.require_uploads_possible()  # an emptied type list allows no file at all: say so before reading any
    async with arc.filer.receive_upload(request) as received:
        upload = received.file
        if upload is None:
            arc.relay.throw("No file part named 'file' in the multipart body.", code="missing_file")
        row = await arc.filer.upload_file(
            upload.path,
            upload.filename,
            content_type=upload.content_type,
            size=upload.size,
            checksum=upload.sha256,
            storage=storage,
            private=private_bool,
            path=path,
            move=True,
        )
    return {
        "file_id": row["file_id"],
        "status": row["status"],
        "private": row["private"],
        "path": row["path"],
    }


async def _use_up_one_time_link(request, nonce: str, expires: int) -> bool:
    """Record the first use of a one-time link by this client (its address and browser). False when it was already
    used and this request is not allowed to repeat it (see `FilerProvider.claim_one_time`)."""
    import hashlib

    ip = getattr(request, "client_ip", None) or ""
    agent = (getattr(request, "headers", None) or {}).get("user-agent", "")
    client = hashlib.sha256(f"{ip}|{agent}".encode()).hexdigest()
    return await arc.filer.claim_one_time(nonce, client, expires)


@arc.relay.whitelist(methods=["GET"], roles=["Guest"], path="/files/{file_id}")
async def serve_file(
    file_id: str,
    request=None,
    exp: int | str | None = None,
    sig: str | None = None,
    ot: str | None = None,
) -> Any:
    from filer import one_time_subject, storages
    from filer.tokens import verify
    from gateway.request import FileResponse, Response, StreamResponse

    row = await arc.relay.get("filerfile", {"file_id": file_id}, arc.relay.all_columns("filerfile"))
    if row is None or row["status"] not in ("clean", "skipped"):
        arc.relay.throw("Not found.", status=404, code="not_found")
    if row["private"]:
        # `row["private"]` (the DB row) is authoritative here, never
        # `file_id`'s own pub_/pri_ prefix — the prefix is only a routing
        # hint for nginx's regex location match, not an authorization
        # signal (docs §9's own note on this).
        #
        # `exp` always arrives as a plain query-string str (relay's kwarg
        # merging never coerces beyond that — the same documented,
        # known limitation file_upload's `_as_bool` already works around
        # for `private`); parse it explicitly rather than trust the type
        # annotation, which only helps callers going through
        # arc.relay.call() directly with a real int.
        try:
            exp_int = int(exp) if exp is not None else None
        except (TypeError, ValueError):
            exp_int = None
        # A one-time link (`ot`) was signed over the file AND its own random id, so the id can't be added to
        # another link or taken off this one.
        if ot is not None and not re.fullmatch(r"[0-9a-f]{24}", ot):
            arc.relay.throw("You are not authorised to do this.", status=403, code="forbidden")
        subject = f"/files/{file_id}" if ot is None else one_time_subject(file_id, ot)
        if not (
            exp_int is not None
            and sig
            and verify(
                subject,
                exp_int,
                sig,
                arc.filer._signing_secret(),
                scheme=arc.filer.url_signing_scheme(),
            )
        ):
            arc.relay.throw("You are not authorised to do this.", status=403, code="forbidden")
        if ot is not None and not await _use_up_one_time_link(request, ot, exp_int):
            arc.relay.throw(
                "This link has already been used.", status=410, code="link_used"
            )

    try:
        provider = await storages.provider(row["storage"])
    except storages.UnknownStorage:
        _logger.warning("file %s is in storage '%s', which no longer exists", file_id, row["storage"])
        return Response(
            content={"error": "File storage is temporarily unavailable. Try again shortly.", "code": "storage_unavailable"},
            status_code=503,
            headers={"Retry-After": "30", "Cache-Control": "no-store"},
        )
    inline = row["content_type"] in _INLINE_ALLOWLIST
    disposition = "inline" if inline else _content_disposition(row["original_filename"])
    headers = {"Content-Disposition": disposition}
    if inline:
        # SAMEORIGIN, not the gateway-wide default DENY (see
        # gateway/middleware.py's security_headers_middleware for why an
        # explicit header here is actually respected rather than
        # silently overridden) — needed so an inline-allowlisted file
        # (image/PDF) can render in this app's own preview `<iframe>`.
        # A forced-download `attachment` response never sets this at
        # all, so it keeps the stricter DENY default — framing doesn't
        # matter for a download, and there's no reason to relax it there.
        headers["X-Frame-Options"] = "SAMEORIGIN"
    if provider.kind == "local":
        # The SERVER sends the file (ASGI pathsend), at the pace the client reads it. Sending it as chunks from
        # here does not slow down for a slow client: the server queues them all, so a 1 GiB download held about
        # 1 GiB in the worker (docs/audit-logic-performance.md P3).
        return FileResponse(
            path=provider.path_of(row["storage_key"]), media_type=row["content_type"], headers=headers
        )
    if provider.kind != "local" and (not inline or provider.redirect_inline):
        # A file goes straight from its storage to the browser: sent from here it would sit in the worker (granian
        # queues every chunk whatever the client's pace). An image or PDF shown in this app's own <img>/<iframe>
        # is only redirected by a storage set to "always redirect": the page's Content-Security-Policy then names
        # that storage's address (filer.storages.csp_sources), which a redirect to it needs. Other inline files keep
        # streaming from here. See S3Provider.redirect_url for when the answer is None.
        link = await provider.redirect_url(
            row["storage_key"], row["size_bytes"], content_type=row["content_type"], content_disposition=disposition
        )
        if link is not None:
            return Response(content=b"", status_code=302, headers={"Location": link}, media_type="text/plain")
    # Open S3 and read one bounded chunk BEFORE committing the HTTP status.
    # Merely constructing read_stream() does no I/O: it is an async generator.
    source = provider.read_stream(row["storage_key"])
    try:
        first = await anext(source, None)
    except FileNotFoundError:
        await source.aclose()
        arc.relay.throw("Not found.", status=404, code="not_found")
    except (BotoCoreError, ClientError, OSError):
        await source.aclose()
        _logger.warning("storage read failed for file %s", file_id, exc_info=True)
        return Response(
            content={"error": "File storage is temporarily unavailable. Try again shortly.", "code": "storage_unavailable"},
            status_code=503,
            headers={"Retry-After": "30", "Cache-Control": "no-store"},
        )
    except BaseException:
        await source.aclose()
        raise
    return StreamResponse(
        source=_DownloadStream(source, first),
        media_type=row["content_type"],
        headers=headers,
    )
