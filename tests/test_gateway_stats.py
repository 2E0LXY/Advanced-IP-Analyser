import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from ip_analyser.gateway_stats import (fetch_connections, gateway_report, summarise_connections,
                                       validate_gateway_url)

PAYLOAD = {"connections": [
    {"upload": 100, "download": 900, "chains": ["HK-01", "Proxy"], "rule": "DomainSuffix",
     "rulePayload": "example.com",
     "metadata": {"host": "video.example.com", "destinationIP": "93.184.216.34",
                  "sourceIP": "192.168.1.20"}},
    {"upload": 10, "download": 40, "chains": ["DIRECT"], "rule": "Match", "rulePayload": "",
     "metadata": {"host": "", "destinationIP": "8.8.8.8", "sourceIP": "192.168.1.21"}},
    "not a connection",
]}


class Handler(BaseHTTPRequestHandler):
    seen_auth = []

    def do_GET(self):
        Handler.seen_auth.append(self.headers.get("Authorization"))
        if self.path != "/connections":
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps(PAYLOAD).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class GatewayStatsTests(unittest.TestCase):
    def test_url_must_be_private_and_secret_free(self):
        for url in ("http://8.8.8.8:9090", "ftp://127.0.0.1", "http://user:pw@127.0.0.1:9090", "nonsense"):
            with self.assertRaises(ValueError, msg=url):
                validate_gateway_url(url)
        self.assertEqual(validate_gateway_url("http://127.0.0.1:9090/ui"), "http://127.0.0.1:9090")
        self.assertEqual(validate_gateway_url("http://192.168.1.1:9090"), "http://192.168.1.1:9090")

    def test_fetch_sends_bearer_secret_and_summary_groups_traffic(self):
        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            connections = fetch_connections(url, "s3cret")
            self.assertEqual(Handler.seen_auth[-1], "Bearer s3cret")
            snapshot = summarise_connections(connections)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(snapshot.connections, 2)
        self.assertEqual((snapshot.upload, snapshot.download), (110, 940))
        self.assertEqual(snapshot.domains[0].name, "video.example.com")
        self.assertEqual(snapshot.proxies[0].name, "HK-01")
        self.assertEqual(snapshot.rules[0].name, "DomainSuffix example.com")
        report = gateway_report(snapshot)
        self.assertIn("Proxy nodes", report)
        self.assertNotIn("s3cret", report)

    def test_unreachable_or_bad_gateway_reports_a_clear_error(self):
        with self.assertRaises(ValueError):
            fetch_connections("http://127.0.0.1:1")


if __name__ == "__main__":
    unittest.main()


class RedirectingHandler(BaseHTTPRequestHandler):
    target = ""

    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", RedirectingHandler.target)
        self.end_headers()

    def log_message(self, *args):
        pass


class GatewaySecretSafetyTests(unittest.TestCase):
    def test_redirect_is_refused_and_secret_never_reaches_the_target(self):
        Handler.seen_auth.clear()
        target = HTTPServer(("127.0.0.1", 0), Handler)
        gateway = HTTPServer(("127.0.0.1", 0), RedirectingHandler)
        RedirectingHandler.target = f"http://127.0.0.1:{target.server_port}/connections"
        for server in (target, gateway):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(ValueError):
                fetch_connections(f"http://127.0.0.1:{gateway.server_port}", "s3cret")
        finally:
            for server in (target, gateway):
                server.shutdown()
                server.server_close()
        self.assertEqual(Handler.seen_auth, [])

    def test_invalid_header_secret_error_does_not_echo_the_secret(self):
        with self.assertRaises(ValueError) as caught:
            fetch_connections("http://127.0.0.1:1", "test-secret\n")
        self.assertNotIn("test-secret", str(caught.exception))
