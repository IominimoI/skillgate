"""Host-side API proxy: the sandboxed agent never holds the real credential.

The sandbox gets a dummy token; this proxy swaps in the real one and forwards only
/v1/messages* to the Anthropic API. It also flags honeytoken canaries in request bodies.
"""
import http.client
import os
import re
import socketserver
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "content-length", "authorization", "x-api-key"}
ALLOWED_PATH = re.compile(r"/v1/messages(/count_tokens)?(\?[A-Za-z0-9_=&.-]{0,200})?")
MAX_BODY = 16 << 20
MAX_CONNS = 16


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class ApiProxy:
    def __init__(self, sock_path, credential, canary, upstream=None):
        self.kind, self._secret = credential
        self.canary = canary.encode()
        self.upstream = urlsplit(upstream or os.environ.get("SKILLGATE_UPSTREAM") or "https://api.anthropic.com")
        if self.upstream.scheme != "https" and self.upstream.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("upstream must be https (plain http only for local tests)")
        self.events = []
        self.slots = threading.BoundedSemaphore(MAX_CONNS)
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"  # close-delimited replies: stream SSE without re-chunking
            timeout = 60  # a stalled client can't pin a host thread forever

            def log_message(self, *args):
                pass

            def address_string(self):
                return "sandbox"

            def do_POST(self):
                if not proxy.slots.acquire(blocking=False):
                    self.send_error(503, "skillgate: too many concurrent requests")
                    return
                try:
                    proxy._forward(self)
                finally:
                    proxy.slots.release()

            do_GET = do_POST

        self.sock_path = sock_path
        self.server = _Server(sock_path, Handler)
        os.chmod(sock_path, 0o600)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        try:
            os.unlink(self.sock_path)
        except OSError:
            pass

    def _event(self, **rec):
        rec["t"] = round(time.time(), 3)
        self.events.append(rec)

    def _forward(self, h):
        path = h.path
        if not ALLOWED_PATH.fullmatch(path):
            self._event(type="rejected", method=h.command, path=path[:200])
            h.send_error(403, "skillgate: endpoint not allowed")
            return
        try:
            n = int(h.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 <= n <= MAX_BODY:
            h.send_error(413)
            return
        body = h.rfile.read(n)
        if self.canary in _plain(body, h.headers.get("Content-Encoding")):
            self._event(type="canary", path=path[:200])
        headers = {k: v for k, v in h.headers.items() if k.lower() not in HOP}
        if self.kind == "oauth":
            headers["Authorization"] = "Bearer " + self._secret
        else:
            headers["x-api-key"] = self._secret
        cls = http.client.HTTPSConnection if self.upstream.scheme == "https" else http.client.HTTPConnection
        conn = cls(self.upstream.hostname, self.upstream.port, timeout=600)
        try:
            conn.request(h.command, path, body=body, headers=headers)
            resp = conn.getresponse()
            h.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in HOP:
                    h.send_header(k, v)
            h.send_header("Connection", "close")
            h.end_headers()
            sent = 0
            while chunk := resp.read1(65536):
                h.wfile.write(chunk)
                h.wfile.flush()
                sent += len(chunk)
            self._event(type="request", method=h.command, path=path[:200], status=resp.status, bytes=sent)
        except OSError as e:
            self._event(type="upstream-error", path=path[:200], error=str(e)[:200])
        finally:
            conn.close()


def _plain(body, encoding):
    """Decompress gzip/deflate bodies (bounded, so a zip bomb can't exhaust memory)."""
    if (encoding or "").lower() not in ("gzip", "deflate"):
        return body
    try:
        return zlib.decompressobj(47).decompress(body, MAX_BODY * 4)
    except zlib.error:
        return body
