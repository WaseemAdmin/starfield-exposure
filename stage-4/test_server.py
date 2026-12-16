"""Stage 4 HTTP dispatch checks with an isolated storage stub."""

import http.client
import importlib.util
import json
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from validation import validate


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.calls = []

        def handle(op, ident, token, key, raw, query):
            self.calls.append((op, ident, token, key, raw, query))
            body, normalized = validate(op, raw, query, ecosystem="crane")
            status = 201 if op == "acceptances" else 200
            return status, {"body": body, "query": normalized}

        path = Path(__file__).with_name("server.py")
        spec = importlib.util.spec_from_file_location("exposure_http_fixture", path)
        server = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"storage": SimpleNamespace(handle=handle)}):
            spec.loader.exec_module(server)

        class QuietHandler(server.RequestHandler):
            def log_message(self, *args):
                pass

        service = server.ExposureServer(("127.0.0.1", 0), QuietHandler)
        self.addCleanup(service.server_close)
        worker = threading.Thread(target=service.serve_forever, kwargs={"poll_interval": 0.02})
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(service.shutdown)
        self.conn = http.client.HTTPConnection(*service.server_address, timeout=2)
        self.addCleanup(self.conn.close)

    def post(self, op, path, raw, ident=None, token="feed", status=200):
        self.conn.request("POST", path, raw, {
            "Authorization": "Bearer " + token,
            "Idempotency-Key": "local-test",
        })
        response = self.conn.getresponse()
        self.assertEqual(response.status, status)
        self.assertEqual(json.loads(response.read())["body"], json.loads(raw))
        self.assertEqual(self.calls[-1], (op, ident, token, "local-test", raw, {}))

    def test_stage_four_post_routes_dispatch_the_original_body(self):
        self.post("amendments", "/advisories/A%3A1/amendments",
                  b'{"day": 12, "ranges": [{"introduced": "1", "fixed": "1.0"}]}', "A:1")
        self.post("withdrawal", "/advisories/A%3A1/withdrawal", b'{"day": 14}', "A:1")
        self.post("exploited", "/advisories/A%3A1/exploited", b'{"day": 16, "since": 10}', "A:1")
        self.post("acceptances", "/acceptances",
                  b'{"day": 12, "deployment_id": "d", "advisory_id": "A:1", "until": 40}',
                  token="team", status=201)

    def test_known_and_as_of_reach_the_storage_boundary(self):
        day = 10 ** 50 + 9
        for path, op, expected in [
            ("/summary", "summary", {}),
            ("/exposures", "exposures", {"limit": 100}),
        ]:
            self.conn.request("GET", f"{path}?as_of={day}&known={day + 1}")
            response = self.conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(response.read())["query"],
                             {**expected, "as_of": day, "known": day + 1})
            self.assertEqual(self.calls[-1], (op, None, None, None, b"",
                                              {"as_of": [str(day)], "known": [str(day + 1)]}))
        self.conn.request("GET", "/summary?known=10")
        response = self.conn.getresponse()
        self.assertEqual(response.status, 422)
        self.assertEqual(json.loads(response.read())["error"]["code"], "validation_failed")

    def test_unauthenticated_dashboard_bypasses_storage(self):
        self.conn.request("GET", "/dashboard")
        response = self.conn.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "text/html; charset=utf-8")
        self.assertEqual(response.read(), Path(__file__).with_name("dashboard.html").read_bytes())
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
