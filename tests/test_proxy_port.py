"""Тесты автоподбора локального порта прокси и API настроек.

Сканирование в тестах идёт только по 127.0.0.1 и только по явно заданным
портам, поэтому тесты не зависят от реального прокси на машине.
"""

import os
import socket
import tempfile
import unittest
from unittest.mock import patch

from config import config
from main import Api, build_diagnostics_report, get_log_path
from proxy_port import (
    candidate_ports,
    detect_open_proxy_port,
    normalize_host,
    probe_port,
    resolve_proxy_port,
)


def _closed_local_port() -> int:
    """Возвращает свободный порт 127.0.0.1, который сейчас никто не слушает."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


class _ListeningPort:
    """Открывает TCP-порт на 127.0.0.1 на время теста."""

    def __enter__(self) -> int:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        return self.sock.getsockname()[1]

    def __exit__(self, exc_type, exc, tb):
        self.sock.close()
        return False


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


class ProxyPortDetectionTests(unittest.TestCase):
    def test_detects_open_port_after_closed_one(self):
        closed = _closed_local_port()
        with _ListeningPort() as open_port:
            result = detect_open_proxy_port(
                host="127.0.0.1",
                candidates=[closed, open_port],
                timeout=0.3,
            )

        self.assertTrue(result["found"], result)
        self.assertEqual(result["port"], open_port)
        self.assertEqual(result["open_port"], open_port)
        self.assertIn(str(open_port), result["proxy_label"])

    def test_no_open_port_keeps_default_10809(self):
        closed_ports = [_closed_local_port() for _ in range(3)]
        result = detect_open_proxy_port(
            host="127.0.0.1",
            candidates=closed_ports,
            timeout=0.1,
        )

        self.assertFalse(result["found"], result)
        self.assertEqual(result["port"], 10809)
        self.assertIsNone(result["open_port"])
        self.assertIn("не найден", result["message"])
        self.assertIn("10809", result["message"])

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
        with _ListeningPort() as open_port:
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


if __name__ == "__main__":
    unittest.main()
