"""Тесты автоподбора локального порта прокси и API настроек.

Сканирование в тестах идёт только по 127.0.0.1 и только по явно заданным
портам, поэтому тесты не зависят от реального прокси на машине.
"""

import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import requests

from checker import Checker
from config import (
    ProxyPortError,
    config,
    resolve_env_proxy_port,
    validate_proxy_port,
)
from main import Api, build_diagnostics_report, get_log_path
from proxy_port import (
    candidate_ports,
    detect_open_proxy_port,
    format_proxy_label,
    format_proxy_url,
    normalize_host,
    probe_port,
    proxy_target,
    resolve_proxy_port,
    verify_http_proxy,
)


REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _closed_local_port() -> int:
    """Возвращает свободный порт 127.0.0.1, который сейчас никто не слушает."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


class _ListeningPort:
    """Открывает TCP-порт на 127.0.0.1 на время теста.

    Соединение принимается на уровне ОС, но приложение не отвечает:
    так имитируется посторонняя программа, которая просто слушает порт.
    """

    def __enter__(self) -> int:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        return self.sock.getsockname()[1]

    def __exit__(self, exc_type, exc, tb):
        self.sock.close()
        return False


class _TcpServer:
    """Мини-сервер на 127.0.0.1 с настраиваемым HTTP-ответом."""

    def __init__(self, response: bytes = None, delay: float = 0.0, responder=None):
        self.response = response
        self.delay = delay
        self.responder = responder
        self._stop = threading.Event()
        self._thread = None
        self.sock = None

    def __enter__(self) -> int:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.sock.getsockname()[1]

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._handle(conn)

    def _handle(self, conn) -> None:
        try:
            conn.settimeout(0.5)
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 4096:
                chunk = conn.recv(1024)
                if not chunk:
                    return
                request += chunk
            if self.delay:
                time.sleep(self.delay)
            payload = self.responder(request) if self.responder else self.response
            if payload:
                conn.sendall(payload)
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
        return False


def _proxy_responder(request: bytes) -> bytes:
    """Отвечает как прокси, но только на корректный CONNECT-запрос."""
    request_line = request.split(b"\r\n", 1)[0]
    if request_line.startswith(b"CONNECT ") and b" HTTP/1." in request_line:
        return b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
    return b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"


class _FakeHttpProxy(_TcpServer):
    """Имитация настоящего HTTP-прокси: отвечает на CONNECT как прокси."""

    def __init__(self):
        super().__init__(responder=_proxy_responder)


class ProxyPortConfigTests(unittest.TestCase):
    def test_default_proxy_port_is_10809(self):
        self.assertEqual(config.DEFAULT_PROXY_PORT, 10809)
        self.assertEqual(config.PROXY_PORT_CANDIDATES[0], 10809)

    def test_popular_ports_are_in_candidates(self):
        ports = candidate_ports()
        for expected in (10809, 10808, 7897, 2080, 20808):
            self.assertIn(expected, ports)

    def test_candidates_are_unique_and_valid(self):
        ports = candidate_ports([10809, 10809, 0, 70000, "bad", 10808, 10808])
        self.assertEqual(ports, [10809, 10808])

    def test_non_loopback_host_is_replaced(self):
        self.assertEqual(normalize_host("8.8.8.8"), "127.0.0.1")
        self.assertEqual(normalize_host("example.com"), "127.0.0.1")
        self.assertEqual(normalize_host("127.0.0.2"), "127.0.0.2")
        self.assertEqual(normalize_host("[::1]"), "::1")


class ProxyPortDetectionTests(unittest.TestCase):
    def test_detects_open_port_after_closed_one(self):
        closed = _closed_local_port()
        with _FakeHttpProxy() as open_port:
            result = detect_open_proxy_port(
                host="127.0.0.1",
                candidates=[closed, open_port],
                timeout=0.3,
            )

        self.assertTrue(result["found"], result)
        self.assertEqual(result["port"], open_port)
        self.assertEqual(result["open_port"], open_port)
        self.assertIn(str(open_port), result["proxy_label"])

    def test_no_open_port_keeps_fallback_port(self):
        closed_ports = [_closed_local_port() for _ in range(3)]
        fallback = _closed_local_port()
        with patch.object(config, "DEFAULT_PROXY_PORT", fallback):
            result = detect_open_proxy_port(
                host="127.0.0.1",
                candidates=closed_ports,
                timeout=0.1,
            )

        self.assertFalse(result["found"], result)
        self.assertEqual(result["port"], fallback)
        self.assertIsNone(result["open_port"])
        self.assertIn("не найден", result["message"])
        self.assertIn(str(fallback), result["message"])

    def test_fallback_port_is_probed_even_if_not_in_candidates(self):
        closed = _closed_local_port()
        with _FakeHttpProxy() as open_fallback:
            with patch.object(config, "DEFAULT_PROXY_PORT", open_fallback):
                result = detect_open_proxy_port(
                    host="127.0.0.1",
                    candidates=[closed],
                    timeout=0.3,
                )

        self.assertTrue(result["found"], result)
        self.assertEqual(result["port"], open_fallback)
        self.assertEqual(result["open_port"], open_fallback)
        self.assertIn(open_fallback, [probe["port"] for probe in result["probes"]])
        self.assertIn(open_fallback, result["candidates"])

    def test_explicit_closed_port_is_not_overwritten(self):
        closed = _closed_local_port()
        result = resolve_proxy_port(
            closed,
            host="127.0.0.1",
            timeout=0.1,
            probe=True,
        )

        self.assertEqual(result["port"], closed)
        self.assertFalse(result["found"], result)
        self.assertFalse(result["auto"])
        self.assertIn(str(closed), result["message"])
        self.assertIn("Direct", result["message"])

    def test_auto_resolution_chooses_open_port(self):
        closed = _closed_local_port()
        with _FakeHttpProxy() as open_port:
            with patch.object(config, "PROXY_PORT_CANDIDATES", (closed, open_port)):
                result = resolve_proxy_port(None, host="127.0.0.1", timeout=0.3)

        self.assertTrue(result["auto"])
        self.assertTrue(result["found"], result)
        self.assertEqual(result["port"], open_port)

    def test_probe_reports_closed_port(self):
        closed = _closed_local_port()
        result = probe_port("127.0.0.1", closed, timeout=0.1)
        self.assertFalse(result["open"], result)
        self.assertEqual(result["port"], closed)

    def test_non_proxy_open_port_is_not_confirmed(self):
        fallback = _closed_local_port()
        with _ListeningPort() as open_port:
            with patch.object(config, "DEFAULT_PROXY_PORT", fallback):
                result = detect_open_proxy_port(
                    host="127.0.0.1",
                    candidates=[open_port],
                    timeout=0.1,
                )

        self.assertFalse(result["found"], result)
        self.assertIsNone(result["open_port"])
        self.assertEqual(result["port"], fallback)
        probe = result["probes"][0]
        self.assertTrue(probe["open"])
        self.assertFalse(probe["http_proxy"])
        self.assertIn("не подтверждены как HTTP-прокси", result["message"])

    def test_detection_skips_non_proxy_port_and_finds_later_proxy(self):
        with _ListeningPort() as non_proxy_port:
            with _FakeHttpProxy() as proxy_port:
                result = detect_open_proxy_port(
                    host="127.0.0.1",
                    candidates=[non_proxy_port, proxy_port],
                    timeout=0.3,
                )

        self.assertTrue(result["found"], result)
        self.assertEqual(result["port"], proxy_port)
        self.assertEqual(result["open_port"], proxy_port)

    def test_explicit_non_proxy_open_port_is_not_confirmed(self):
        with _ListeningPort() as open_port:
            result = resolve_proxy_port(
                open_port,
                host="127.0.0.1",
                timeout=0.1,
                probe=True,
            )

        self.assertFalse(result["found"], result)
        self.assertIsNone(result["open_port"])
        self.assertEqual(result["port"], open_port)
        self.assertIn("не отвечает как HTTP-прокси", result["message"])

    def test_explicit_http_proxy_is_confirmed(self):
        with _FakeHttpProxy() as proxy_port:
            result = resolve_proxy_port(
                proxy_port,
                host="127.0.0.1",
                timeout=0.3,
                probe=True,
            )

        self.assertTrue(result["found"], result)
        self.assertEqual(result["port"], proxy_port)
        self.assertTrue(result["probes"][0]["http_proxy"])


class HttpProxyVerificationTests(unittest.TestCase):
    def test_http_proxy_response_is_detected(self):
        with _FakeHttpProxy() as port:
            result = verify_http_proxy("127.0.0.1", port, timeout=0.3)

        self.assertTrue(result["http_proxy"], result)
        self.assertEqual(result["status_code"], 502)
        self.assertIsNone(result["error"])

    def test_typical_proxy_statuses_are_detected(self):
        cases = {
            200: "Connection established",
            403: "Forbidden",
            407: "Proxy Authentication Required",
        }
        for status, reason in cases.items():
            with self.subTest(status=status):
                response = (
                    f"HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n\r\n"
                ).encode("ascii")
                with _TcpServer(response=response) as port:
                    result = verify_http_proxy("127.0.0.1", port, timeout=0.3)

                self.assertTrue(result["http_proxy"], result)
                self.assertEqual(result["status_code"], status)

    def test_ordinary_http_server_is_not_proxy(self):
        response = b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n"
        with _TcpServer(response=response) as port:
            result = verify_http_proxy("127.0.0.1", port, timeout=0.3)

        self.assertFalse(result["http_proxy"], result)
        self.assertEqual(result["status_code"], 501)
        self.assertIn("не как HTTP-прокси", result["error"])

    def test_non_http_response_is_rejected(self):
        with _TcpServer(response=b"SSH-2.0-OpenSSH_9.0\r\n") as port:
            result = verify_http_proxy("127.0.0.1", port, timeout=0.3)

        self.assertFalse(result["http_proxy"], result)
        self.assertIsNone(result["status_code"])
        self.assertIn("не похож на HTTP", result["error"])

    def test_connection_closed_without_response_is_rejected(self):
        with _TcpServer(response=b"") as port:
            result = verify_http_proxy("127.0.0.1", port, timeout=0.3)

        self.assertFalse(result["http_proxy"], result)
        self.assertIn("без HTTP-ответа", result["error"])

    def test_connection_refused_is_reported_without_exception(self):
        closed = _closed_local_port()
        result = verify_http_proxy("127.0.0.1", closed, timeout=0.1)

        self.assertFalse(result["http_proxy"], result)
        self.assertIsNotNone(result["error"])

    def test_silent_port_times_out_within_hard_limit(self):
        with _TcpServer(response=None, delay=0.6) as port:
            started = time.monotonic()
            result = verify_http_proxy("127.0.0.1", port, timeout=0.1)
            elapsed = time.monotonic() - started

        self.assertFalse(result["http_proxy"], result)
        self.assertIn("Таймаут", result["error"])
        self.assertLess(elapsed, 0.5, f"проверка заняла {elapsed:.2f} с")


class IPv6ProxyUrlTests(unittest.TestCase):
    def test_format_helpers_bracket_ipv6(self):
        self.assertEqual(format_proxy_url("::1", 10809), "http://[::1]:10809")
        self.assertEqual(format_proxy_label("::1", 10809), "[::1]:10809")
        self.assertEqual(format_proxy_url("[::1]", 10809), "http://[::1]:10809")
        self.assertEqual(
            format_proxy_url("127.0.0.1", 10809), "http://127.0.0.1:10809"
        )

    def test_direct_target_forms_valid_ipv6_url(self):
        target = proxy_target(10809, host="::1", mode="direct")

        self.assertEqual(target["host"], "::1")
        self.assertEqual(target["proxy_url"], "http://[::1]:10809")
        self.assertEqual(target["proxy_label"], "[::1]:10809")

    def test_explicit_ipv6_port_keeps_valid_url(self):
        closed = _closed_local_port()
        probe = {
            "host": "::1",
            "port": closed,
            "open": False,
            "latency_ms": 0.1,
            "error": "ConnectionRefusedError",
        }
        with patch("proxy_port.probe_port", return_value=probe):
            result = resolve_proxy_port(closed, host="::1", timeout=0.1)

        self.assertFalse(result["found"])
        self.assertEqual(result["proxy_url"], f"http://[::1]:{closed}")
        self.assertEqual(result["proxy_label"], f"[::1]:{closed}")
        self.assertIn(f"[::1]:{closed}", result["message"])

    def test_auto_detection_forms_valid_ipv6_url(self):
        fallback = _closed_local_port()
        probe = {
            "host": "::1",
            "port": fallback,
            "open": False,
            "latency_ms": 0.1,
            "error": "ConnectionRefusedError",
        }
        with patch.object(config, "DEFAULT_PROXY_PORT", fallback):
            with patch("proxy_port.probe_port", return_value=probe):
                result = detect_open_proxy_port(
                    host="::1",
                    candidates=[fallback],
                    timeout=0.1,
                )

        self.assertFalse(result["found"])
        self.assertEqual(result["port"], fallback)
        self.assertEqual(result["proxy_url"], f"http://[::1]:{fallback}")
        self.assertIn("[::1]", result["message"])


class CheckerIPv6Tests(unittest.TestCase):
    def test_default_url_brackets_ipv6_host(self):
        with patch.object(config, "PROXY_HOST", "::1"):
            with patch.object(config, "PROXY_PORT", 10809):
                checker = Checker(mode="proxy")

        self.assertEqual(checker.proxy_url, "http://[::1]:10809")
        self.assertEqual(checker._proxy_label(), "[::1]:10809")

    def test_broken_proxy_url_does_not_raise_in_label(self):
        expected = format_proxy_label(config.PROXY_HOST, config.PROXY_PORT)
        for raw in ("http://::1:10809", "http://[::1:10809", "http://[localhost]:10809"):
            with self.subTest(raw=raw):
                checker = Checker(mode="proxy", proxy_url=raw)
                self.assertEqual(checker._proxy_label(), expected)

    def test_network_error_is_not_reported_as_internal(self):
        checker = Checker(mode="proxy", proxy_url="http://[::1]:10809")
        error = requests.exceptions.ConnectionError("Connection refused")
        with patch.object(checker, "_request", side_effect=error):
            result = checker.get_ip_info()

        self.assertFalse(result["success"])
        self.assertIn("Прокси", result["error"])
        self.assertNotIn("Внутренняя", result["error"])


class ApiProxySettingsTests(unittest.TestCase):
    def test_prepare_target_direct_uses_default_without_probe(self):
        port, url, mode, target = Api._prepare_target(None, "direct")
        self.assertEqual(port, 10809)
        self.assertEqual(url, "http://127.0.0.1:10809")
        self.assertEqual(mode, "direct")
        self.assertEqual(target["mode"], "direct")
        self.assertIsNone(target["port_open"])

    def test_prepare_target_keeps_explicit_port(self):
        closed = _closed_local_port()
        port, url, mode, target = Api._prepare_target(closed, "proxy")
        self.assertEqual(port, closed)
        self.assertEqual(url, f"http://127.0.0.1:{closed}")
        self.assertEqual(mode, "proxy")
        self.assertFalse(target["port_open"])
        self.assertFalse(target["auto"])
        self.assertIn(str(closed), target["message"])

    def test_prepare_target_legacy_all_nodes_resolves_to_proxy(self):
        # «All Nodes» отключён в UI и не перебирает узлы: историческое значение
        # должно вести себя как обычный Proxy, а не создавать отдельный режим.
        closed = _closed_local_port()
        port, url, mode, target = Api._prepare_target(closed, "all")
        self.assertEqual(port, closed)
        self.assertEqual(url, f"http://127.0.0.1:{closed}")
        self.assertEqual(mode, "proxy")
        self.assertEqual(target["mode"], "proxy")
        self.assertEqual(target["mode_label"], "Proxy (через локальный прокси)")

    def test_app_info_maps_legacy_all_mode_to_proxy(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(os.environ, {"LOCALAPPDATA": temp_dir}):
                with patch.object(config, "MODE", "all"):
                    info = Api().get_app_info()
        self.assertEqual(info["default_mode"], "proxy")

    def test_proxy_target_legacy_all_mode_reports_proxy(self):
        closed = _closed_local_port()
        target = proxy_target(closed, host="127.0.0.1", mode="all")
        self.assertEqual(target["mode"], "proxy")
        self.assertEqual(target["mode_label"], "Proxy (через локальный прокси)")

    def test_diagnostics_report_uses_effective_mode(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(os.environ, {"LOCALAPPDATA": temp_dir}):
                with patch.object(config, "MODE", "all"):
                    report = build_diagnostics_report()
        self.assertIn("Режим по умолчанию: proxy", report)
        self.assertNotIn("Режим по умолчанию: all", report)

    def test_prepare_target_refuses_invalid_port(self):
        for value in (0, "abc", 70000):
            with self.subTest(value=value):
                port, url, mode, target = Api._prepare_target(value, "proxy")
                self.assertIsNone(port)
                self.assertIsNone(url)
                self.assertEqual(mode, "proxy")
                self.assertIsNotNone(target["error"])

    def test_app_info_reports_defaults_and_paths(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(os.environ, {"LOCALAPPDATA": temp_dir}):
                info = Api().get_app_info()
                log_path = get_log_path()

        self.assertEqual(info["default_port"], 10809)
        self.assertIn(10809, info["candidates"])
        self.assertEqual(info["app_name"], "LOCK.IN")
        self.assertTrue(info["log_path"].endswith("lockin.log"))
        self.assertIn("LOCK.IN", info["log_path"])
        self.assertEqual(str(log_path).split(os.sep)[-1], "lockin.log")

    def test_detect_proxy_port_returns_structured_result(self):
        fake = {
            "host": "127.0.0.1",
            "port": 10809,
            "open_port": 10809,
            "found": True,
            "auto": True,
            "proxy_url": "http://127.0.0.1:10809",
            "proxy_label": "127.0.0.1:10809",
            "message": "Локальный прокси найден: 127.0.0.1:10809",
            "candidates": [10809],
            "probes": [],
        }
        with patch("main.detect_open_proxy_port", return_value=fake):
            result = Api().detect_proxy_port()

        self.assertTrue(result["found"])
        self.assertEqual(result["port"], 10809)

    def test_diagnostics_report_contains_key_sections(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(os.environ, {"LOCALAPPDATA": temp_dir}):
                report = build_diagnostics_report(
                    last_target={"mode": "proxy", "port": 10809},
                    last_summary={"level": "ok", "detail": "Все проверки прошли"},
                    last_error=None,
                    last_detection={"found": True, "port": 10809},
                )

        self.assertIn("LOCK.IN", report)
        self.assertIn("отчёт диагностики", report)
        self.assertIn("Настройки прокси", report)
        self.assertIn("Последний маршрут", report)
        self.assertIn("10809", report)
        self.assertIn("lockin.log", report)


class ProxyPortValidationTests(unittest.TestCase):
    def test_valid_ports_are_accepted(self):
        self.assertEqual(validate_proxy_port(10809), 10809)
        self.assertEqual(validate_proxy_port("10809"), 10809)
        self.assertEqual(validate_proxy_port(" 1 "), 1)
        self.assertEqual(validate_proxy_port(65535), 65535)
        self.assertEqual(validate_proxy_port(10809.0), 10809)

    def test_empty_value_means_auto_only_when_allowed(self):
        self.assertIsNone(validate_proxy_port(None))
        self.assertIsNone(validate_proxy_port(""))
        self.assertIsNone(validate_proxy_port("   "))
        with self.assertRaises(ProxyPortError):
            validate_proxy_port("", allow_auto=False)

    def test_invalid_values_are_rejected(self):
        values = (
            0,
            -1,
            65536,
            "0",
            "-1",
            "65536",
            "abc",
            "10809.5",
            "+10809",
            "1e4",
            True,
            10809.5,
        )
        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(ProxyPortError):
                    validate_proxy_port(value)

    def test_candidates_ignore_invalid_values(self):
        self.assertEqual(
            candidate_ports([0, 65536, "+10809", "abc", 10808, "10808", 1]),
            [10808, 1],
        )


class EnvProxyPortTests(unittest.TestCase):
    def test_valid_env_value_is_used(self):
        self.assertEqual(resolve_env_proxy_port("10809", 10809), (10809, True, None))
        self.assertEqual(resolve_env_proxy_port(" 7897 ", 10809), (7897, True, None))

    def test_blank_env_value_means_unset(self):
        self.assertEqual(resolve_env_proxy_port(None, 10809), (10809, False, None))
        self.assertEqual(resolve_env_proxy_port("   ", 10809), (10809, False, None))

    def test_invalid_env_value_is_explicit_error(self):
        for raw in ("0", "-1", "70000", "abc", "10809.5"):
            with self.subTest(raw=raw):
                port, from_env, error = resolve_env_proxy_port(raw, 10809)
                self.assertEqual(port, 0)
                self.assertTrue(from_env)
                self.assertIsNotNone(error)
                self.assertIn("CLASH_PROXY_PORT", error)


class EnvConfigLoadingTests(unittest.TestCase):
    """Проверяет, что config.py реально применяет правило при импорте."""

    def _load_config(self, value):
        code = (
            "from config import config; "
            "print(config.PROXY_PORT, config.PROXY_PORT_FROM_ENV, "
            "bool(config.PROXY_PORT_ERROR))"
        )
        env = dict(os.environ)
        if value is None:
            env.pop("CLASH_PROXY_PORT", None)
        else:
            env["CLASH_PROXY_PORT"] = value
        output = subprocess.check_output(
            [sys.executable, "-c", code],
            cwd=str(REPO_ROOT),
            env=env,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return output.strip()

    def test_default_without_env(self):
        self.assertEqual(self._load_config(None), "10809 False False")

    def test_valid_env(self):
        self.assertEqual(self._load_config("7897"), "7897 True False")

    def test_invalid_env_is_not_replaced_by_default(self):
        for raw in ("0", "70000", "abc", "10809.5"):
            with self.subTest(raw=raw):
                self.assertEqual(self._load_config(raw), "0 True True")


class InvalidExplicitPortTests(unittest.TestCase):
    def test_invalid_port_is_refused_without_autodetect(self):
        with patch("proxy_port.detect_open_proxy_port") as detect:
            detect.side_effect = AssertionError("автопоиск не должен запускаться")
            result = resolve_proxy_port(0, host="127.0.0.1")

        detect.assert_not_called()
        self.assertFalse(result["auto"])
        self.assertFalse(result["found"])
        self.assertIsNone(result["port"])
        self.assertIsNone(result["proxy_url"])
        self.assertIsNotNone(result["error"])
        self.assertIn("1", result["message"])

    def test_non_numeric_and_out_of_range_ports_are_refused(self):
        for value in ("abc", "10809.5", "+10809", 70000, -1):
            with self.subTest(value=value):
                with patch("proxy_port.detect_open_proxy_port") as detect:
                    detect.side_effect = AssertionError("автопоиск не должен запускаться")
                    result = resolve_proxy_port(value, host="127.0.0.1")
                detect.assert_not_called()
                self.assertIsNone(result["port"])
                self.assertIsNotNone(result["error"])

    def test_empty_port_still_autodetects(self):
        fake = {
            "host": "127.0.0.1",
            "port": 10809,
            "open_port": None,
            "found": False,
            "auto": True,
            "proxy_url": "http://127.0.0.1:10809",
            "proxy_label": "127.0.0.1:10809",
            "message": "Локальный прокси не найден",
            "candidates": [10809],
            "probes": [],
        }
        for value in (None, "", "   "):
            with self.subTest(value=value):
                with patch(
                    "proxy_port.detect_open_proxy_port", return_value=fake
                ) as detect:
                    result = resolve_proxy_port(value, host="127.0.0.1")
                detect.assert_called_once()
                self.assertTrue(result["auto"])

    def test_proxy_target_exposes_error_without_probe(self):
        with patch("proxy_port.probe_port") as probe:
            target = proxy_target(0, host="127.0.0.1", mode="proxy")

        probe.assert_not_called()
        self.assertIsNone(target["port"])
        self.assertIsNotNone(target["error"])
        self.assertFalse(target["auto"])


if __name__ == "__main__":
    unittest.main()
