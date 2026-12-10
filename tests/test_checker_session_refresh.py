"""Проверки того, что каждая попытка идёт через новое TCP-соединение.

Это защита от бага «после смены ноды в TUN нужен перезапуск»: старый
keep-alive сокет не должен переиспользоваться ни между проверками, ни
между повторными попытками.
"""

import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from checker import Checker
from config import config
from main import Api


class _JsonHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802 - имя задаёт http.server
        state = self.server.state
        with state["lock"]:
            state["count"] += 1
            count = state["count"]
            state["requests"].append(
                {
                    "port": self.client_address[1],
                    "connection": (self.headers.get("Connection") or "").lower(),
                    "path": self.path,
                }
            )
            drop = state["drop_first"] and count == 1
            fail_with_502 = state["fail_502_times"] >= count

        if drop:
            # Имитация оборванного соединения на стыке смены ноды.
            self.close_connection = True
            self.connection.close()
            return

        if fail_with_502:
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            return

        if self.path.startswith("/dns"):
            payload = json.dumps({"dns": {"ip": "9.9.9.9", "geo": "US"}}).encode(
                "utf-8"
            )
        elif self.path.startswith("/ok"):
            payload = json.dumps({"ok": True}).encode("utf-8")
        else:
            payload = json.dumps(
                {
                    "ip": f"203.0.113.{count}",
                    "city": "Test",
                    "region": "Test",
                    "country": "ZZ",
                    "org": "AS0 Test",
                    "loc": "0,0",
                }
            ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def log_message(self, *args):
        pass


class SessionRefreshTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _JsonHandler)
        self.server.state = {
            "lock": threading.Lock(),
            "count": 0,
            "requests": [],
            "drop_first": False,
            "fail_502_times": 0,
        }
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

        self._saved = {
            "IPINFO_URL": config.IPINFO_URL,
            "RETRY_ATTEMPTS": config.RETRY_ATTEMPTS,
            "RETRY_BACKOFF": config.RETRY_BACKOFF,
        }
        config.IPINFO_URL = (
            f"http://127.0.0.1:{self.server.server_address[1]}/json"
        )
        config.RETRY_ATTEMPTS = 2
        config.RETRY_BACKOFF = 0.0

        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()
        self.server.shutdown()
        self.server.server_close()
        for key, value in self._saved.items():
            setattr(config, key, value)

    @property
    def requests_seen(self):
        return self.server.state["requests"]

    def test_repeated_checks_use_new_connections(self):
        first = self.checker.get_ip_info()
        second = self.checker.get_ip_info()

        self.assertTrue(first["success"], first)
        self.assertTrue(second["success"], second)
        self.assertEqual(len(self.requests_seen), 2)

        ports = [item["port"] for item in self.requests_seen]
        self.assertEqual(len(set(ports)), 2, "TCP-соединение переиспользовано")
        self.assertTrue(
            all(item["connection"] == "close" for item in self.requests_seen),
            self.requests_seen,
        )
        # Каждая проверка должна видеть актуальный ответ, а не закешированный.
        self.assertNotEqual(first["ip"], second["ip"])
        # После запроса в проверке не остаётся открытых сессий/сокетов.
        self.assertEqual(len(self.checker._sessions), 0)

    def test_retry_after_dropped_connection_reconnects(self):
        self.server.state["drop_first"] = True

        result = self.checker.get_ip_info()

        self.assertTrue(result["success"], result)
        self.assertEqual(len(self.requests_seen), 2)
        ports = [item["port"] for item in self.requests_seen]
        self.assertEqual(len(set(ports)), 2, "повтор пошёл в старое соединение")

    def test_retry_after_502_reconnects(self):
        self.server.state["fail_502_times"] = 1

        result = self.checker.get_ip_info()

        self.assertTrue(result["success"], result)
        self.assertEqual(len(self.requests_seen), 2)
        ports = [item["port"] for item in self.requests_seen]
        self.assertEqual(len(set(ports)), 2, "повтор переиспользовал сокет")

    def test_closed_checker_returns_friendly_error(self):
        self.checker.close()

        result = self.checker.get_ip_info()

        self.assertFalse(result["success"])
        self.assertNotIn("Traceback", result["error"])
        self.assertIn("Проверка остановлена", result["raw_error"])

    def test_unreachable_proxy_message_is_friendly(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            closed_port = sock.getsockname()[1]

        proxy_checker = Checker(
            mode="proxy",
            proxy_url=f"http://127.0.0.1:{closed_port}",
        )
        try:
            result = proxy_checker.get_ip_info()
        finally:
            proxy_checker.close()

        self.assertFalse(result["success"])
        self.assertIn("Прокси", result["error"])
        self.assertNotIn("Traceback", result["error"])


class FakeChecker:
    def __init__(self):
        self.close_calls = 0
        self.closed = False

    def close(self):
        self.close_calls += 1
        self.closed = True


class ApiCheckerLifecycleTests(unittest.TestCase):
    def test_new_run_closes_previous_checker(self):
        api = Api()
        first = FakeChecker()
        second = FakeChecker()

        api._activate_checker(first)
        api._activate_checker(second)

        self.assertEqual(first.close_calls, 1)
        self.assertEqual(second.close_calls, 0)

        self.assertTrue(api.cancel_check())
        self.assertEqual(second.close_calls, 1)
        self.assertFalse(api.cancel_check())

    def test_shutdown_closes_active_checker(self):
        api = Api()
        checker = FakeChecker()
        api._activate_checker(checker)

        api.shutdown()

        self.assertEqual(checker.close_calls, 1)


class ApiRunCheckTests(unittest.TestCase):
    """Два запуска подряд в одном Api должны видеть свежие данные."""

    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _JsonHandler)
        self.server.state = {
            "lock": threading.Lock(),
            "count": 0,
            "requests": [],
            "drop_first": False,
            "fail_502_times": 0,
        }
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{self.server.server_address[1]}"

        self._saved = {
            "IPINFO_URL": config.IPINFO_URL,
            "SERVICES": config.SERVICES,
            "RETRY_ATTEMPTS": config.RETRY_ATTEMPTS,
            "RETRY_BACKOFF": config.RETRY_BACKOFF,
            "DNS_ECHO_URL": Checker.DNS_ECHO_URL,
        }
        config.IPINFO_URL = base + "/json"
        config.RETRY_ATTEMPTS = 1
        config.RETRY_BACKOFF = 0.0
        config.SERVICES = [
            {
                "id": "one",
                "name": "One",
                "url": base + "/ok",
                "method": "GET",
                "expected_statuses": [200],
            },
            {
                "id": "two",
                "name": "Two",
                "url": base + "/ok",
                "method": "GET",
                "expected_statuses": [200],
            },
        ]
        Checker.DNS_ECHO_URL = base + "/dns"
        self.api = Api()

    def tearDown(self):
        self.api.shutdown()
        self.server.shutdown()
        self.server.server_close()
        config.IPINFO_URL = self._saved["IPINFO_URL"]
        config.SERVICES = self._saved["SERVICES"]
        config.RETRY_ATTEMPTS = self._saved["RETRY_ATTEMPTS"]
        config.RETRY_BACKOFF = self._saved["RETRY_BACKOFF"]
        Checker.DNS_ECHO_URL = self._saved["DNS_ECHO_URL"]

    def test_two_runs_in_same_api_see_fresh_data(self):
        first = self.api.run_check(7897, "PROXY", "direct", "token-1")
        second = self.api.run_check(7897, "PROXY", "direct", "token-2")

        self.assertEqual(first["run_id"], "token-1")
        self.assertEqual(second["run_id"], "token-2")
        self.assertEqual(first["target"]["port"], 7897)
        self.assertEqual(first["target"]["mode"], "direct")
        self.assertFalse(first["target"]["auto"])
        self.assertTrue(first["ip_info"]["success"], first)
        self.assertTrue(second["ip_info"]["success"], second)
        self.assertNotEqual(first["ip_info"]["ip"], second["ip_info"]["ip"])
        self.assertTrue(second["dns_info"]["success"], second["dns_info"])
        self.assertEqual(len(second["results"]), 2)
        self.assertEqual(
            {item["badge"] for item in second["results"]},
            {"badge-success"},
        )
        # После завершения проверки активных сессий не остаётся.
        self.assertIsNone(self.api._active_checker)
        self.assertFalse(self.api.cancel_check())


if __name__ == "__main__":
    unittest.main()
