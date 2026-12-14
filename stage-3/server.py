"""Thread per HTTP connection, one durable service for the container."""
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from service import Service


DASHBOARD = Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8")


class Server(ThreadingHTTPServer):
    request_queue_size = 128


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args):
        # Neither headers nor URLs belong in the container logs.
        pass

    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = []
            while True:
                line = self.rfile.readline(65537)
                size = int(line.split(b";", 1)[0], 16)
                if size < 0:
                    raise ValueError()
                if not size:
                    while self.rfile.readline(65537) not in (b"\r\n", b""):
                        pass
                    return b"".join(chunks)
                chunks.append(self.rfile.read(size))
                if self.rfile.read(2) != b"\r\n":
                    raise ValueError()
        size = int(self.headers.get("Content-Length", "0"))
        if size < 0:
            raise ValueError()
        return self.rfile.read(size)

    def header(self, name):
        values = self.headers.get_all(name, [])
        return values[0] if len(values) == 1 else ""

    def respond(self):
        try:
            raw = self.body()
        except (ValueError, OverflowError):
            self.close_connection = True
            raw = b""
        content_type = "application/json"
        try:
            if self.command == "GET" and urlsplit(self.path).path == "/dashboard":
                status, text = 200, DASHBOARD
                content_type = "text/html; charset=utf-8"
            else:
                status, text = self.server.service.handle(
                    self.command, self.path, self.header("Authorization"),
                    self.header("Idempotency-Key"), raw)
        except Exception as exc:
            print("Request failed", type(exc).__name__, file=sys.stderr, flush=True)
            status = 500
            text = '{"error":{"code":"internal_error","message":"Request failed"}}'
        payload = text.encode("utf-8")
        self.send_response(status)
        if payload:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    do_GET = do_POST = respond


if __name__ == "__main__":
    service = Service(os.environ.get("EXPOSURE_DB", "exposure.sqlite3"))
    with Server(("0.0.0.0", int(os.environ.get("PORT", 8080))), Handler) as server:
        server.service = service
        server.serve_forever()
