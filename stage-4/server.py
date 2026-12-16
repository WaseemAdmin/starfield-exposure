"""HTTP entry point for Exposure Stage 4."""

import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote

import storage
from common import ApiError


ROUTES = {
    ("GET", "/health"): "health",
    ("GET", "/dashboard"): "dashboard",
    ("POST", "/_test/reset"): "reset",
    ("GET", "/_test/export"): "export",
    ("POST", "/_test/import"): "import",
    ("POST", "/tokens"): "tokens",
    ("POST", "/releases"): "releases",
    ("POST", "/yanks"): "yanks",
    ("POST", "/advisories"): "advisories",
    ("GET", "/exposures"): "exposures",
    ("POST", "/acceptances"): "acceptances",
    ("POST", "/plans"): "plans",
    ("POST", "/freezes"): "freezes",
    ("GET", "/summary"): "summary",
}
ID_ROUTES = {
    ("GET", "advisories", ""): "advisory",
    ("POST", "advisories", "/exploited"): "exploited",
    ("POST", "advisories", "/amendments"): "amendments",
    ("POST", "advisories", "/withdrawal"): "withdrawal",
    ("GET", "deployments", ""): "deployment",
    ("POST", "deployments", "/scans"): "scans",
    ("POST", "deployments", "/changes"): "changes",
}
DECIMAL = re.compile(r"[0-9]+")
HEXADECIMAL = re.compile(rb"[0-9a-fA-F]+")
DASHBOARD = Path(__file__).with_name("dashboard.html")
DASHBOARD_POLICY = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'"
)


def _route(method, path):
    op = ROUTES.get((method, path))
    if op is not None:
        return op, None
    if not path.startswith("/"):
        return None, None
    collection, slash, resource = path[1:].partition("/")
    ident, separator, action = resource.partition("/")
    if not slash or not ident:
        return None, None
    op = ID_ROUTES.get((method, collection, separator + action))
    return op, unquote(ident) if op is not None else None


class ExposureServer(ThreadingHTTPServer):
    request_queue_size = 128


class RequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10

    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def _dispatch(self):
        path, _, raw_query = self.path.partition("?")
        op, ident = _route(self.command, path)
        if op is None:
            self.close_connection = True
            self._send_error(404, "not_found", "No such endpoint.")
            return
        raw = self._read_body()
        if op == "health":
            self._send_json(200, {"status": "ok"})
            return
        if op == "dashboard":
            self._send_payload(
                200,
                DASHBOARD.read_bytes(),
                "text/html; charset=utf-8",
                (("Content-Security-Policy", DASHBOARD_POLICY),),
            )
            return

        token = None
        authorization = self.headers.get_all("Authorization", [])
        if len(authorization) == 1:
            scheme, _, value = authorization[0].partition(" ")
            if scheme.lower() == "bearer":
                token = value.strip(" \t") or None
        keys = self.headers.get_all("Idempotency-Key", [])
        key = keys[0] if len(keys) == 1 else None
        query = parse_qs(raw_query, keep_blank_values=True)
        try:
            status, response = storage.handle(op, ident, token, key, raw, query)
        except ApiError as error:
            self._send_error(error.status, error.code, error.message)
        else:
            self._send_json(status, response)

    def _read_body(self):
        try:
            transfer_encodings = self.headers.get_all("Transfer-Encoding", [])
            lengths = self.headers.get_all("Content-Length", [])
            if transfer_encodings:
                if lengths or len(transfer_encodings) != 1:
                    raise ValueError
                if transfer_encodings[0].strip().lower() != "chunked":
                    raise ValueError
                return self._read_chunks()
            if lengths:
                if len(lengths) != 1 or not DECIMAL.fullmatch(lengths[0].strip()):
                    raise ValueError
                body = bytearray()
                self._read_into(body, int(lengths[0]))
                return bytes(body)
            return b""
        except (ValueError, OSError):
            # Storage still checks the caller and path before reporting a body error.
            self.close_connection = True
            return b"!"

    def _read_into(self, body, remaining):
        while remaining:
            data = self.rfile.read(min(remaining, 65536))
            if not data:
                raise ValueError
            body.extend(data)
            remaining -= len(data)

    def _framing_line(self):
        line = self.rfile.readline(65537)
        if len(line) > 65536 or not line.endswith(b"\r\n"):
            raise ValueError
        return line[:-2]

    def _read_chunks(self):
        body = bytearray()
        while True:
            size, _, _ = self._framing_line().partition(b";")
            if not HEXADECIMAL.fullmatch(size):
                raise ValueError
            count = int(size, 16)
            if count == 0:
                while line := self._framing_line():
                    if b":" not in line:
                        raise ValueError
                return bytes(body)
            self._read_into(body, count)
            if self.rfile.read(2) != b"\r\n":
                raise ValueError

    def _send_json(self, status, response):
        payload = None
        if response is not None:
            payload = json.dumps(response, separators=(",", ":")).encode("utf-8")
        self._send_payload(status, payload, "application/json")

    def _send_payload(self, status, payload, content_type, headers=()):
        self.send_response(status)
        if self.close_connection:
            self.send_header("Connection", "close")
        for name, value in headers:
            self.send_header(name, value)
        if payload is not None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload is not None and self.command != "HEAD":
            self.wfile.write(payload)

    def _send_error(self, status, code, message):
        self._send_json(status, {"error": {"code": code, "message": message}})

    def send_error(self, code, message=None, explain=None):
        self.close_connection = True
        self._send_error(code, "invalid_http_request", self.responses[code][0])


def main():
    # Days have no digit limit in the API and are stored as exact decimal text.
    sys.set_int_max_str_digits(0)
    port = int(os.environ.get("PORT", "8080"))
    storage.initialize()
    with ExposureServer(("0.0.0.0", port), RequestHandler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
