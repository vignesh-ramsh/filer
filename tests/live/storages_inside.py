"""Storages on this machine (Crate, S3) with the connection guard refusing what it does not know (see arc.testing)."""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import arc
import httpx
from arc.testing import run_checks
from filer import storages
from filer.providers import StorageConfig

files = {}


class Crate(BaseHTTPRequestHandler):
    """As much of Crate's API as storing and reading a file needs; HEAD is S3's "is this bucket there"."""

    def answer(self, status, content=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content if self.command != "HEAD" else b"")

    def do_HEAD(self):
        self.answer(200)

    def do_GET(self):
        self.answer(200, files.get(self.path, b"{}"))

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/v1/files":
            files["/latest"] = body.split(b"\r\n\r\n")[-1].split(b"\r\n--")[0]
            self.answer(201, b"{}")
        else:  # the link names Crate's public address; ARC must use the one it was given
            self.answer(200, json.dumps({"url": "https://files.example.com/latest"}).encode())

    def log_message(self, *_):
        pass


def serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Crate)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_port


async def main(check):
    port, other = serve(), serve()
    os.environ["ARC_SECRET_FILER_CRATE_KEY"] = "key"
    os.environ["ARC_SECRET_FILER_S3_ID"] = os.environ["ARC_SECRET_FILER_S3_KEY"] = "key"
    arc.settings.declare("filer_crate_key", secret=True, type=str)
    arc.settings.declare("filer_s3_id", secret=True, type=str)
    arc.settings.declare("filer_s3_key", secret=True, type=str)
    check("the guard is on", arc.guard.mode() == "block")
    await arc.relay.save("filerstorage", {"title": "my-crate", "kind": "crate", "endpoint": f"http://localhost:{port}", "secret_ref": "filer_crate_key", "uploads_enabled": True})
    await arc.relay.save("filerstorage", {
        "title": "my-s3", "kind": "s3", "endpoint": f"http://127.0.0.1:{port}", "bucket": "b", "region": "us-east-1",
        "key_id_ref": "filer_s3_id", "secret_ref": "filer_s3_key", "uploads_enabled": True,
    })  # fmt: skip
    for title in ("my-crate", "my-s3"):
        got = await (await storages.provider(title)).check()
        check(f"{title} on this machine is reached", got["ok"], got)
    row = await arc.filer.upload(b"kept in crate", filename="a.txt", content_type="text/plain", private=True, storage="my-crate")
    got = (await arc.filer.read_file(row["file_id"]))[1]
    check("a file goes to Crate and comes back", got == b"kept in crate", got)
    for size, wanted in ((13, None), (12, 413)):
        try:
            await arc.filer.read_file(row["file_id"], max_bytes=size)
            got = None
        except arc.relay.RelayError as error:
            got = error.http_status
        check(f"read at most {size} bytes: {wanted}", got == wanted, got)

    async def refused(port):
        try:
            async with httpx.AsyncClient() as client:
                await client.get(f"http://127.0.0.1:{port}/")
        except httpx.ConnectError:
            return True
        return False

    check("another server on this machine is not reached", await refused(other))
    await arc.pgdb.execute("DELETE FROM filerfile")
    for title in ("my-crate", "my-s3"):
        row = await arc.relay.get("filerstorage", {"title": title}, ["id"])
        await arc.relay.delete("filerstorage", row["id"])
    await storages._storages.get()
    check("nor is Crate once it is no storage any more", await refused(port))

    amazon = storages.addresses(StorageConfig(title="t", kind="s3", bucket="b", region="eu-west-1"))
    check("S3 without keys may ask the server for its own", "http://169.254.169.254" in amazon and "https://b.s3.eu-west-1.amazonaws.com" in amazon, amazon)
    amazon = storages.addresses(StorageConfig(title="t", kind="s3", bucket="b", region="eu-west-1", key_id_ref="filer_a", secret_ref="filer_b"))
    check("S3 with keys may not", not any("169.254" in address for address in amazon), amazon)


run_checks(main)
