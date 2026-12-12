"""P1 п.6: расширенные сценарии ошибок, повторов и изоляции запусков.

Модуль не ходит во внешнюю сеть:
- DNS-эхо и HTTP-ответы подменяются моками;
- проверка протокола HTTP-прокси использует только локальный loopback-сокет;
- проверки запусков работают на локальных заглушках Checker.

Для каждого направления есть проверка повторного появления ошибки после
предыдущего успеха (и наоборот), чтобы результаты не «залипали».
"""

import json
import socket
import threading
import time
import unittest
from unittest.mock import patch

import requests

from checker import Checker
from config import config
from main import Api
from proxy_port import (
    detect_open_proxy_port,
    resolve_proxy_port,
    verify_http_proxy,
)


# ---------------------------------------------------------------------------
# Общие заглушки
# ---------------------------------------------------------------------------


class FakeResponse:
    """Минимальный HTTP-ответ для checker/_request без сети."""

    def __init__(self, status_code=200, payload=None, json_error=None):
        self.status_code = status_code
        self._payload = payload
        self._json_error = json_error
        self.headers = {"Content-Length": "0"}
        self._content = b""
        self._content_consumed = True
        self.closed = False

    def json(self):
        if self._json_error is not None:
            raise self._json_error
        return self._payload

    def iter_content(self, chunk_size=64 * 1024):
        return iter(())

    def close(self):
        self.closed = True


class FakeSession:
    """Сессия requests, отдающая заранее заданный результат или исключение."""

    def __init__(self, outcome):
        self.outcome = outcome
        self.closed = False

    def request(self, **kwargs):
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome

    def close(self):
        self.closed = True


def _service(service_id="one", expected_statuses=None):
    return {
        "id": service_id,
        "name": f"Service {service_id}",
        "url": f"https://example.com/{service_id}",
        "method": "GET",
        "expected_statuses": expected_statuses or [200],
    }


def _dns_payload(resolver="192.0.2.53", geo="Test DNS"):
    return {"dns": {"ip": resolver, "geo": geo}}


class _SequenceTcpServer:
    """Локальный TCP-сервер: отдаёт ответы из списка по порядку соединений."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.index = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self.sock = None

    def __enter__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.sock.getsockname()[1]

    def _next_response(self):
        with self._lock:
            if not self.responses:
                return None
            index = min(self.index, len(self.responses) - 1)
            self.index += 1
            return self.responses[index]

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                request = b""
                while b"\r\n\r\n" not in request and len(request) < 4096:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    request += chunk
                # probe_port проверяет только TCP-connect и сразу закрывает
                # соединение. Такое подключение не должно расходовать
                # заготовленный HTTP-ответ.
                if not request:
                    continue
                response = self._next_response()
                if response:
                    conn.sendall(response)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def __exit__(self, exc_type, exc, tb):
        self._stop.set()
        if self.sock is not None:
            self.sock.close()
        if self._thread is not None:
            self._thread.join(timeout=1)
        return False


class _ReservedClosedPort:
    """Порт, который удерживается занятым, но не слушает соединения.

    Нужен как гарантированно закрытый fallback: если просто освободить порт,
    ОС может выдать его локальному тестовому серверу, и сценарий станет
    недетерминированным.
    """

    def __enter__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        return self.sock.getsockname()[1]

    def __exit__(self, exc_type, exc, tb):
        self.sock.close()
        return False


class _FakeChecker:
    """Заглушка Checker для проверки событий и жизненного цикла запусков."""

    def __init__(
        self,
        ip="203.0.113.10",
        resolver="192.0.2.53",
        service_delay=0.0,
        ip_barrier=None,
        ip_gate=None,
    ):
        self.ip = ip
        self.resolver = resolver
        self.service_delay = service_delay
        self.ip_barrier = ip_barrier
        self.ip_gate = ip_gate
        self.entered = threading.Event()
        self.closed = False

    def get_ip_info(self):
        self.entered.set()
        if self.ip_barrier is not None:
            self.ip_barrier.wait(timeout=15)
        if self.ip_gate is not None:
            self.ip_gate.wait(timeout=15)
        return {
            "success": True,
            "ip": self.ip,
            "city": "Test",
            "country": "ZZ",
            "org": "AS0 Test",
            "latency_ms": 1.0,
        }

    def check_dns(self):
        return {
            "success": True,
            "status": Checker.DNS_STATUS_OK,
            "mode": "direct",
            "mode_label": "Direct",
            "resolver": self.resolver,
            "system_resolver": self.resolver,
            "latency_ms": 1.0,
            "detail": "ok",
            "evidence": {},
        }

    def check_service(self, cfg):
        if self.service_delay:
            time.sleep(self.service_delay)
        return {
            "id": cfg.get("id"),
            "name": cfg.get("name"),
            "success": True,
            "unlocked": True,
            "status_code": 200,
            "latency_ms": 1.0,
            "connection": Checker.CONNECTION_OK,
            "connection_ok": True,
            "http_response_received": True,
            "status_group": "2xx",
            "availability": Checker.AVAILABILITY_AVAILABLE,
            "availability_confirmed": True,
            "expected_status_match": True,
            "explanation": None,
            "evidence": "ok",
            "error": None,
            "raw_error": None,
        }

    def close(self):
        self.closed = True


_SCRIPT_PREFIX = "window.dispatchEvent(new CustomEvent("
_SCRIPT_MARKER = ", { detail: "
_SCRIPT_SUFFIX = " }));"


def _parse_event_script(script):
    if not script.startswith(_SCRIPT_PREFIX) or not script.endswith(_SCRIPT_SUFFIX):
        raise AssertionError(f"Неожиданный формат скрипта: {script!r}")
    head, tail = script[len(_SCRIPT_PREFIX):].split(_SCRIPT_MARKER, 1)
    payload = tail[: -len(_SCRIPT_SUFFIX)]
    return json.loads(head), json.loads(payload)


class _RecordingWindow:
    def __init__(self):
        self.scripts = []
        self._lock = threading.Lock()

    def evaluate_js(self, script):
        with self._lock:
            self.scripts.append(script)

    def events(self):
        with self._lock:
            scripts = list(self.scripts)
        return [_parse_event_script(script) for script in scripts]

    def events_of(self, run_id):
        return [
            (name, detail)
            for name, detail in self.events()
            if detail.get("run_id") == run_id
        ]


# ---------------------------------------------------------------------------
# 1. DNS: ошибки, пограничные признаки, повтор после успеха/ошибки
# ---------------------------------------------------------------------------


class DnsErrorAndRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="proxy", proxy_url="http://127.0.0.1:10809")

    def tearDown(self):
        self.checker.close()

    def test_dns_timeout_then_success_then_timeout_again(self):
        timeout = requests.exceptions.ConnectTimeout("connect timed out")
        outcomes = [
            timeout,
            FakeResponse(200, payload=_dns_payload("192.0.2.53")),
            timeout,
        ]

        with patch.object(self.checker, "_request", side_effect=outcomes):
            first = self.checker._dns_probe({"http": "http://127.0.0.1:10809"})
            second = self.checker._dns_probe({"http": "http://127.0.0.1:10809"})
            third = self.checker._dns_probe({"http": "http://127.0.0.1:10809"})

        self.assertFalse(first["ok"], first)
        self.assertIsNone(first["resolver"])
        self.assertIn("Прокси", first["error"])
        self.assertIn("ConnectTimeout", first["raw_error"])

        self.assertTrue(second["ok"], second)
        self.assertEqual(second["resolver"], "192.0.2.53")
        self.assertIsNone(second["error"])

        # Ошибка после успеха не должна «залипать»: результат снова ошибка.
        self.assertFalse(third["ok"], third)
        self.assertIn("Прокси", third["error"])

    def test_dns_http_error_malformed_json_and_bad_payload_are_errors(self):
        cases = [
            (FakeResponse(503, payload={}), "HTTP 503"),
            (FakeResponse(200, json_error=ValueError("bad json")), "некорректный ответ"),
            (FakeResponse(200, payload={"dns": []}), "некорректный ответ"),
            (FakeResponse(200, payload={"dns": {"ip": {"nested": 1}}}), "некорректный ответ"),
        ]

        for response, expected in cases:
            with self.subTest(status=response.status_code, expected=expected):
                with patch.object(self.checker, "_request", return_value=response):
                    result = self.checker._dns_probe(None)

                self.assertFalse(result["ok"], result)
                self.assertIsNone(result["resolver"])
                self.assertIn(expected, result["error"])

    def test_check_dns_recovers_after_unexpected_exception(self):
        good = {
            "success": True,
            "status": Checker.DNS_STATUS_OK,
            "mode": "proxy",
            "mode_label": "через прокси 127.0.0.1:10809",
            "resolver": "192.0.2.53",
            "resolver_geo": "Test DNS",
            "system_resolver": "192.0.2.54",
            "latency_ms": 5,
            "detail": "ok",
            "error": None,
            "raw_error": None,
            "evidence": {"comparison_performed": True},
        }

        with patch.object(
            self.checker, "_run_dns_check", side_effect=[RuntimeError("boom"), good]
        ):
            first = self.checker.check_dns()
            second = self.checker.check_dns()

        self.assertFalse(first["success"], first)
        self.assertEqual(first["status"], Checker.DNS_STATUS_ERROR)
        self.assertIn("boom", first["raw_error"])

        self.assertTrue(second["success"], second)
        self.assertEqual(second["status"], Checker.DNS_STATUS_OK)
        self.assertEqual(second["resolver"], "192.0.2.53")

    def test_dns_classification_does_not_stick_between_calls(self):
        # Приватный -> обычный -> подтверждённая утечка -> снова приватный.
        results = [
            Checker._classify_dns_leak(
                "192.168.1.1", None, "192.168.1.1", None, True
            ),
            Checker._classify_dns_leak(
                "192.0.0.9", "Provider A", "192.88.99.1", "Provider B", True
            ),
            Checker._classify_dns_leak(
                "192.0.0.9", "Provider A", "192.0.0.9", "Provider A", True
            ),
            Checker._classify_dns_leak(
                "10.0.0.1", None, "192.0.0.10", None, True
            ),
        ]

        self.assertEqual(
            [item["status"] for item in results],
            [
                Checker.DNS_STATUS_SUSPECT,
                Checker.DNS_STATUS_OK,
                Checker.DNS_STATUS_LEAK,
                Checker.DNS_STATUS_SUSPECT,
            ],
        )

    def test_ipv6_private_resolver_is_borderline_not_confirmed_leak(self):
        result = Checker._classify_dns_leak(
            "fd00::1", "Provider A", "fd00::2", "Provider A", True
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_SUSPECT)
        self.assertIn("локальный или приватный", result["detail"])
        self.assertFalse(result["evidence"]["same_resolver"])


# ---------------------------------------------------------------------------
# 2. HTTP-ответы и повторные срабатывания классификации
# ---------------------------------------------------------------------------


class HttpClassificationRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def _check_sequence(self, outcomes):
        with patch.object(self.checker, "_request", side_effect=outcomes):
            return [
                self.checker.check_service(_service())
                for _ in range(len(outcomes))
            ]

    def test_status_classification_does_not_stick_after_previous_result(self):
        results = self._check_sequence(
            [
                FakeResponse(200),
                FakeResponse(301),
                FakeResponse(401),
                FakeResponse(403),
                FakeResponse(500),
                FakeResponse(404),
                FakeResponse(200),
            ]
        )

        self.assertEqual(
            [item["availability"] for item in results],
            [
                "available",
                "redirect",
                "auth_required",
                "access_denied",
                "server_error",
                "not_found",
                "available",
            ],
        )
        self.assertEqual(
            [item["availability_confirmed"] for item in results],
            [True, False, False, False, False, False, True],
        )
        self.assertTrue(all(item["http_response_received"] for item in results))

    def test_timeout_and_connection_error_recover_to_success(self):
        results = self._check_sequence(
            [
                FakeResponse(200),
                requests.exceptions.ReadTimeout("read timed out"),
                requests.exceptions.ConnectionError("connection refused"),
                FakeResponse(204),
            ]
        )

        self.assertEqual(results[0]["availability"], "available")
        self.assertEqual(results[1]["connection"], "timeout")
        self.assertEqual(results[1]["availability"], "timeout")
        self.assertFalse(results[1]["http_response_received"])
        self.assertEqual(results[2]["connection"], "connection_error")
        self.assertEqual(results[2]["availability"], "connection_error")
        self.assertFalse(results[2]["http_response_received"])
        self.assertEqual(results[3]["availability"], "available")
        self.assertTrue(results[3]["availability_confirmed"])
        self.assertEqual(results[3]["status_code"], 204)

    def test_repeated_server_errors_are_classified_each_time(self):
        results = self._check_sequence([FakeResponse(503), FakeResponse(503)])

        for result in results:
            self.assertEqual(result["status_group"], "5xx")
            self.assertEqual(result["availability"], "server_error")
            self.assertFalse(result["availability_confirmed"])

    def test_timeout_retry_then_success_and_repeated_final_failure(self):
        sessions = [
            FakeSession(requests.exceptions.ReadTimeout("timeout")),
            FakeSession(requests.exceptions.ReadTimeout("timeout")),
            FakeSession(FakeResponse(200)),
        ]
        with patch.object(self.checker, "_new_session", side_effect=sessions), patch.object(
            self.checker, "_retry_backoff"
        ), patch.object(config, "RETRY_ATTEMPTS", 3):
            response = self.checker._request("GET", "http://example.invalid/")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(all(session.closed for session in sessions))
        self.assertEqual(len(self.checker._sessions), 0)

        failing = [
            FakeSession(requests.exceptions.ReadTimeout("timeout")) for _ in range(3)
        ]
        with patch.object(
            self.checker, "_new_session", side_effect=failing
        ), patch.object(self.checker, "_retry_backoff"), patch.object(
            config, "RETRY_ATTEMPTS", 3
        ):
            with self.assertRaises(requests.exceptions.ReadTimeout) as caught:
                self.checker._request("GET", "http://example.invalid/")

        self.assertEqual(getattr(caught.exception, "_lockin_attempts", None), 3)
        self.assertTrue(all(session.closed for session in failing))
        self.assertEqual(len(self.checker._sessions), 0)

    def test_ssl_error_is_not_retried(self):
        session = FakeSession(requests.exceptions.SSLError("certificate verify failed"))
        with patch.object(
            self.checker, "_new_session", side_effect=[session]
        ), patch.object(self.checker, "_retry_backoff"), patch.object(
            config, "RETRY_ATTEMPTS", 3
        ):
            with self.assertRaises(requests.exceptions.SSLError):
                self.checker._request("GET", "http://example.invalid/")

        self.assertTrue(session.closed)


# ---------------------------------------------------------------------------
# 3. Протокол HTTP-прокси, автоподбор и явный порт
# ---------------------------------------------------------------------------


_PROXY_502 = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
_ORDINARY_501 = b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n"
_PROXY_200 = b"HTTP/1.1 200 Connection established\r\n\r\n"
_PROXY_504 = b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n"
_INVALID_STATUS = b"HTTP/1.1 200OK\r\n\r\n"


class ProxyProtocolRecoveryTests(unittest.TestCase):
    def test_verify_proxy_repeats_statuses_without_caching(self):
        responses = [_PROXY_502, _ORDINARY_501, _PROXY_200, _PROXY_504, _INVALID_STATUS]
        with _SequenceTcpServer(responses) as port:
            results = [
                verify_http_proxy("127.0.0.1", port, timeout=1.0)
                for _ in responses
            ]

        self.assertEqual(
            [item["http_proxy"] for item in results],
            [True, False, True, True, False],
        )
        self.assertEqual(
            [item["status_code"] for item in results],
            [502, 501, 200, 504, None],
        )
        self.assertIn("не как HTTP-прокси", results[1]["error"])
        self.assertIn("не похож на HTTP", results[4]["error"])

    def test_explicit_port_keeps_choice_after_protocol_failure(self):
        responses = [_PROXY_502, _ORDINARY_501]
        with _SequenceTcpServer(responses) as port:
            first = resolve_proxy_port(
                port, host="127.0.0.1", timeout=1.0, probe=True
            )
            second = resolve_proxy_port(
                port, host="127.0.0.1", timeout=1.0, probe=True
            )

        self.assertTrue(first["found"], first)
        self.assertEqual(first["port"], port)
        self.assertFalse(first["auto"])

        self.assertFalse(second["found"], second)
        self.assertEqual(second["port"], port)
        self.assertFalse(second["auto"])
        self.assertIn("не отвечает как HTTP-прокси", second["message"])

    def test_auto_detection_reflects_current_protocol_on_each_call(self):
        responses = [_PROXY_502, _ORDINARY_501, _PROXY_200]
        with _ReservedClosedPort() as fallback:
            with _SequenceTcpServer(responses) as port:
                with patch.object(config, "DEFAULT_PROXY_PORT", fallback):
                    first = detect_open_proxy_port(
                        host="127.0.0.1", candidates=[port], timeout=1.0
                    )
                    second = detect_open_proxy_port(
                        host="127.0.0.1", candidates=[port], timeout=1.0
                    )
                    third = detect_open_proxy_port(
                        host="127.0.0.1", candidates=[port], timeout=1.0
                    )

        self.assertTrue(first["found"], first)
        self.assertEqual(first["port"], port)
        self.assertFalse(second["found"], second)
        self.assertEqual(second["port"], fallback)
        self.assertIn("не подтверждены как HTTP-прокси", second["message"])
        self.assertTrue(third["found"], third)
        self.assertEqual(third["port"], port)

    def test_verify_closed_port_after_success_is_error(self):
        with _SequenceTcpServer([_PROXY_502]) as port:
            success = verify_http_proxy("127.0.0.1", port, timeout=1.0)
        with _ReservedClosedPort() as closed:
            failure = verify_http_proxy("127.0.0.1", closed, timeout=0.1)

        self.assertTrue(success["http_proxy"], success)
        self.assertFalse(failure["http_proxy"], failure)
        self.assertIsNotNone(failure["error"])


# ---------------------------------------------------------------------------
# 4-5. Изоляция run_id, смена маршрута, отмена и таймауты
# ---------------------------------------------------------------------------


_SERVICES = [
    {
        "id": "one",
        "name": "One",
        "url": "http://127.0.0.1:9/one",
        "method": "GET",
        "expected_statuses": [200],
    },
    {
        "id": "two",
        "name": "Two",
        "url": "http://127.0.0.1:9/two",
        "method": "GET",
        "expected_statuses": [200],
    },
    {
        "id": "three",
        "name": "Three",
        "url": "http://127.0.0.1:9/three",
        "method": "GET",
        "expected_statuses": [200],
    },
]

_TARGET = {
    "mode": "direct",
    "proxy_label": "Direct",
    "port": None,
    "port_open": None,
}


class RunIsolationAndCancellationTests(unittest.TestCase):
    def setUp(self):
        self.window = _RecordingWindow()
        self.api = Api(window_ref=self.window)

    def tearDown(self):
        self.api.shutdown()

    def test_stale_run_keeps_its_token_after_new_run_finished(self):
        gate = threading.Event()
        old = _FakeChecker(ip="203.0.113.10", ip_gate=gate)
        new = _FakeChecker(ip="203.0.113.20")
        fakes = iter([old, new])

        with patch("main.Checker", side_effect=lambda *a, **k: next(fakes)):
            holder = {}

            def run_old():
                holder["result"] = self.api.run_check(
                    None, "PROXY", "direct", "run-old"
                )

            thread = threading.Thread(target=run_old)
            thread.start()
            self.assertTrue(old.entered.wait(5), "старый запуск не начался")

            new_result = self.api.run_check(None, "PROXY", "direct", "run-new")
            gate.set()
            thread.join(timeout=15)

        self.assertFalse(thread.is_alive(), "старый запуск не завершился")
        self.assertEqual(holder["result"]["run_id"], "run-old")
        self.assertEqual(new_result["run_id"], "run-new")
        self.assertTrue(old.closed)
        self.assertTrue(new.closed)

        events = self.window.events()
        self.assertTrue(all(detail.get("run_id") in {"run-old", "run-new"} for _, detail in events))

        new_finished = [
            index
            for index, (name, detail) in enumerate(events)
            if name == "check-finished" and detail.get("run_id") == "run-new"
        ]
        old_finished = [
            index
            for index, (name, detail) in enumerate(events)
            if name == "check-finished" and detail.get("run_id") == "run-old"
        ]
        self.assertEqual(len(new_finished), 1)
        self.assertEqual(len(old_finished), 1)
        # Опоздавший старый запуск завершился позже нового, но его событие
        # осталось помечено старым run_id и не подменило новый результат.
        self.assertGreater(old_finished[0], new_finished[0])

        self.assertEqual(self.api._emit_ts, {})

    def test_release_emit_state_only_removes_requested_run(self):
        self.api._emit_ts = {"run-old": 1.0, "run-new": 2.0}

        self.api._release_emit_state("run-old")

        self.assertEqual(self.api._emit_ts, {"run-new": 2.0})

    def test_new_route_creates_new_checker_and_closes_previous(self):
        old = _FakeChecker()
        new = _FakeChecker()
        fakes = iter([old, new])
        seen_proxy_urls = []

        def factory(*args, **kwargs):
            seen_proxy_urls.append(kwargs.get("proxy_url"))
            return next(fakes)

        target_old = dict(_TARGET, mode="proxy", port=10809, proxy_label="127.0.0.1:10809")
        target_new = dict(_TARGET, mode="proxy", port=2080, proxy_label="127.0.0.1:2080")
        prepared = iter(
            [
                (10809, "http://127.0.0.1:10809", "proxy", target_old),
                (2080, "http://127.0.0.1:2080", "proxy", target_new),
            ]
        )

        with patch("main.Checker", side_effect=factory), patch.object(
            Api, "_prepare_target", side_effect=lambda *a, **k: next(prepared)
        ):
            first = self.api.run_check(None, "PROXY", "proxy", "run-old")
            second = self.api.run_check(None, "PROXY", "proxy", "run-new")

        self.assertTrue(old.closed)
        self.assertTrue(new.closed)
        self.assertEqual(
            seen_proxy_urls,
            ["http://127.0.0.1:10809", "http://127.0.0.1:2080"],
        )
        self.assertEqual(first["target"]["port"], 10809)
        self.assertEqual(second["target"]["port"], 2080)
        for token in ("run-old", "run-new"):
            names = [name for name, _detail in self.window.events_of(token)]
            self.assertIn("check-finished", names)

    def test_closed_checker_reports_network_checks_as_errors(self):
        checker = Checker(mode="direct", proxy_url=None)
        checker.close()

        ip_first = checker.get_ip_info()
        dns = checker.check_dns()
        service = checker.check_service(_service())
        ip_second = checker.get_ip_info()

        self.assertFalse(ip_first["success"], ip_first)
        self.assertIn("Проверка остановлена", ip_first["raw_error"])
        self.assertFalse(ip_second["success"], ip_second)
        self.assertIn("Проверка остановлена", ip_second["raw_error"])

        self.assertFalse(dns["success"], dns)
        self.assertEqual(dns["status"], Checker.DNS_STATUS_ERROR)

        self.assertFalse(service["success"], service)
        self.assertFalse(service["http_response_received"])
        self.assertEqual(service["status_code"], 0)
        self.assertIn("Проверка остановлена", service["raw_error"])

    def test_cancel_active_check_closes_it_once_and_allows_repeat(self):
        checker = _FakeChecker()
        self.api._activate_checker(checker)

        self.assertTrue(self.api.cancel_check())
        self.assertTrue(checker.closed)
        # Повторная отмена уже закрытого запуска — не ошибка, но и не действие.
        self.assertFalse(self.api.cancel_check())

    def test_cancel_during_run_still_emits_final_event_with_its_token(self):
        gate = threading.Event()
        checker = _FakeChecker(ip="203.0.113.30", ip_gate=gate)
        holder = {}

        with patch("main.Checker", return_value=checker):

            def run():
                holder["result"] = self.api.run_check(
                    None, "PROXY", "direct", "run-cancel"
                )

            thread = threading.Thread(target=run)
            thread.start()
            self.assertTrue(checker.entered.wait(5), "запуск не начался")
            self.assertTrue(self.api.cancel_check())
            self.assertTrue(checker.closed)

            gate.set()
            thread.join(timeout=15)

        self.assertFalse(thread.is_alive(), "запуск не завершился")
        self.assertEqual(holder["result"]["run_id"], "run-cancel")
        events = self.window.events_of("run-cancel")
        names = [name for name, _detail in events]
        self.assertIn("check-finished", names)
        self.assertEqual(names.count("check-finished"), 1)
        self.assertTrue(all(detail.get("run_id") == "run-cancel" for _, detail in events))


# ---------------------------------------------------------------------------
# 4. Параллельные запуски и порядок событий
# ---------------------------------------------------------------------------


class ParallelEventOrderTests(unittest.TestCase):
    def setUp(self):
        self.window = _RecordingWindow()
        self.api = Api(window_ref=self.window)

    def tearDown(self):
        self.api.shutdown()

    def _parallel_run(self, tokens, barrier):
        fakes = {}
        threads = []

        def target(token, fake):
            self.api._run_check(
                fake,
                group="PROXY",
                mode="direct",
                run_token=token,
                target=dict(_TARGET),
            )

        for index, token in enumerate(tokens):
            fake = _FakeChecker(
                ip=f"203.0.113.{index + 10}",
                resolver=f"192.0.2.{index + 10}",
                service_delay=0.001 * (index + 1),
                ip_barrier=barrier,
            )
            fakes[token] = fake
            thread = threading.Thread(target=target, args=(token, fake))
            threads.append(thread)
            thread.start()

        for thread in threads:
            thread.join(timeout=15)
            self.assertFalse(thread.is_alive(), "запуск не завершился")
        return fakes

    def test_parallel_runs_keep_order_and_isolate_results(self):
        tokens = ["run-a", "run-b", "run-c", "run-d"]
        barrier = threading.Barrier(len(tokens))
        with patch.object(config, "SERVICES", _SERVICES), patch(
            "main.EVENT_MIN_INTERVAL", 0.0
        ):
            fakes = self._parallel_run(tokens, barrier)

        for token in tokens:
            events = self.window.events_of(token)
            names = [name for name, _detail in events]
            self.assertEqual(names[-1], "check-finished", (token, names))
            self.assertEqual(names.count("check-finished"), 1, (token, names))

            service_progress = [
                detail["progress"]
                for name, detail in events
                if name == "service-result"
            ]
            self.assertEqual(service_progress, sorted(service_progress))
            self.assertEqual(service_progress[-1], 100)
            self.assertEqual(len(service_progress), len(_SERVICES))

            ip_done = [
                detail
                for name, detail in events
                if name == "check-progress" and detail.get("step") == "ip_done"
            ]
            self.assertEqual(len(ip_done), 1, (token, ip_done))
            self.assertEqual(ip_done[0]["ip_info"]["ip"], fakes[token].ip)

            dns_events = [detail for name, detail in events if name == "dns-result"]
            self.assertEqual(len(dns_events), 1, (token, dns_events))
            self.assertEqual(dns_events[0]["dns_info"]["resolver"], fakes[token].resolver)

        for token in tokens:
            self.api._release_emit_state(token)

    def test_repeated_parallel_batches_still_deliver_final_events(self):
        with patch.object(config, "SERVICES", _SERVICES):
            for batch in range(2):
                tokens = [f"batch-{batch}-a", f"batch-{batch}-b"]
                barrier = threading.Barrier(len(tokens))
                self._parallel_run(tokens, barrier)

                for token in tokens:
                    events = self.window.events_of(token)
                    names = [name for name, _detail in events]
                    self.assertIn("check-finished", names, (token, names))
                    self.assertEqual(names.count("check-finished"), 1, (token, names))
                    self.api._release_emit_state(token)


if __name__ == "__main__":
    unittest.main()
