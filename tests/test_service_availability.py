"""P0.2: явное разделение сети, HTTP-ответа и доступности сервиса.

Проверки не ходят в сеть: запрос к сервису подменяется готовым ответом
или исключением. Тесты фиксируют, что тайм-аут/ошибка соединения не
выдаются за HTTP-ответ, а 3xx/401/403/404/5xx не выдаются за
подтверждённую доступность.
"""

import unittest
from unittest.mock import patch

import requests

from checker import Checker


class _FakeResponse:
    """Минимальный HTTP-ответ: checker читает только status_code."""

    def __init__(self, status_code):
        self.status_code = status_code


def _service(expected_statuses=None):
    return {
        "id": "one",
        "name": "Service one",
        "url": "https://example.com/one",
        "method": "GET",
        "expected_statuses": expected_statuses or [200],
    }


class ServiceAvailabilityTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def _check_response(self, status_code, expected_statuses=None):
        response = _FakeResponse(status_code)
        with patch.object(self.checker, "_request", return_value=response):
            return self.checker.check_service(_service(expected_statuses))

    def _check_error(self, exc):
        with patch.object(self.checker, "_request", side_effect=exc):
            return self.checker.check_service(_service())

    def test_http_status_groups_are_classified_explicitly(self):
        cases = {
            200: ("2xx", "available", True),
            204: ("2xx", "available", True),
            301: ("3xx", "redirect", False),
            302: ("3xx", "redirect", False),
            401: ("401", "auth_required", False),
            403: ("403", "access_denied", False),
            404: ("404", "not_found", False),
            500: ("5xx", "server_error", False),
            503: ("5xx", "server_error", False),
            418: ("4xx", "http_error", False),
        }

        for status_code, (group, availability, confirmed) in cases.items():
            with self.subTest(status_code=status_code):
                result = self._check_response(status_code)

                self.assertTrue(result["success"], result)
                self.assertTrue(result["http_response_received"], result)
                self.assertTrue(result["connection_ok"], result)
                self.assertEqual(result["connection"], "ok")
                self.assertEqual(result["status_code"], status_code)
                self.assertEqual(result["status_group"], group)
                self.assertEqual(result["availability"], availability)
                self.assertEqual(
                    result["availability_confirmed"], confirmed
                )
                self.assertEqual(result["unlocked"], confirmed)
                self.assertIsNone(result["error"])
                self.assertIsNone(result["raw_error"])
                self.assertIn(f"HTTP {status_code}", result["evidence"])

    def test_expected_statuses_do_not_confirm_availability(self):
        for status_code in (301, 401, 403, 404):
            with self.subTest(status_code=status_code):
                result = self._check_response(
                    status_code, expected_statuses=[status_code]
                )

                self.assertTrue(result["expected_status_match"], result)
                self.assertFalse(result["availability_confirmed"], result)
                self.assertFalse(result["unlocked"], result)

    def test_403_is_not_reported_as_network_block(self):
        result = self._check_response(403)

        self.assertEqual(result["availability"], "access_denied")
        self.assertIn("не доказывает сетевую блокировку", result["evidence"])
        self.assertIn("не доказывает сетевую блокировку", result["explanation"])

    def test_timeouts_have_no_http_response(self):
        exceptions = (
            requests.exceptions.ConnectTimeout("connect timed out"),
            requests.exceptions.ReadTimeout("read timed out"),
            requests.exceptions.Timeout("timed out"),
        )

        for exc in exceptions:
            with self.subTest(exc=type(exc).__name__):
                result = self._check_error(exc)

                self.assertFalse(result["success"], result)
                self.assertFalse(result["http_response_received"], result)
                self.assertFalse(result["connection_ok"], result)
                self.assertFalse(result["availability_confirmed"], result)
                self.assertFalse(result["unlocked"], result)
                self.assertEqual(result["status_code"], 0)
                self.assertIsNone(result["status_group"])
                self.assertEqual(result["connection"], "timeout")
                self.assertEqual(result["availability"], "timeout")
                self.assertIn("HTTP-ответ не получен", result["evidence"])

    def test_connection_errors_have_no_http_response(self):
        exceptions = (
            requests.exceptions.ConnectionError("Connection refused"),
            requests.exceptions.ProxyError("Unable to connect to proxy"),
            requests.exceptions.SSLError("certificate verify failed"),
        )

        for exc in exceptions:
            with self.subTest(exc=type(exc).__name__):
                result = self._check_error(exc)

                self.assertFalse(result["success"], result)
                self.assertFalse(result["http_response_received"], result)
                self.assertFalse(result["connection_ok"], result)
                self.assertFalse(result["availability_confirmed"], result)
                self.assertEqual(result["status_code"], 0)
                self.assertIsNone(result["status_group"])
                self.assertEqual(result["connection"], "connection_error")
                self.assertEqual(result["availability"], "connection_error")
                self.assertIn("HTTP-ответ не получен", result["evidence"])

    def test_other_request_error_is_not_mixed_with_http_response(self):
        result = self._check_error(
            requests.exceptions.TooManyRedirects("Exceeded 30 redirects")
        )

        self.assertFalse(result["success"], result)
        self.assertFalse(result["http_response_received"], result)
        self.assertEqual(result["status_code"], 0)
        self.assertIsNone(result["status_group"])
        self.assertEqual(result["connection"], "request_error")
        self.assertEqual(result["availability"], "request_error")

    def test_internal_error_is_not_mixed_with_http_response(self):
        with patch("checker.logger.exception"):
            result = self._check_error(RuntimeError("boom"))

        self.assertFalse(result["success"], result)
        self.assertFalse(result["http_response_received"], result)
        self.assertEqual(result["status_code"], 0)
        self.assertIsNone(result["status_group"])
        self.assertEqual(result["connection"], "not_checked")
        self.assertEqual(result["availability"], "internal_error")


if __name__ == "__main__":
    unittest.main()
