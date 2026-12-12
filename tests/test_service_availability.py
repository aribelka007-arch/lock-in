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
    """Минимальный HTTP-ответ: checker читает статус, заголовки и тело."""

    def __init__(self, status_code, headers=None, content=b""):
        self.status_code = status_code
        self.headers = headers or {}
        self._content = content


def _service(expected_statuses=None, fallback_urls=None):
    service = {
        "id": "one",
        "name": "Service one",
        "url": "https://example.com/one",
        "method": "GET",
        "expected_statuses": expected_statuses or [200],
    }
    if fallback_urls is not None:
        service["fallback_urls"] = fallback_urls
    return service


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

    def test_cloudflare_challenge_403_has_distinct_explanation(self):
        response = _FakeResponse(
            403,
            headers={"cf-mitigated": "challenge"},
            content=b"<title>Just a moment...</title>",
        )
        with patch.object(self.checker, "_request", return_value=response):
            result = self.checker.check_service(_service([200, 403]))

        self.assertEqual(result["availability"], "access_denied")
        self.assertFalse(result["availability_confirmed"])
        self.assertTrue(result["http_response_received"])
        self.assertTrue(result["bot_challenge"])
        self.assertIn("антибот-проверка", result["explanation"])
        self.assertIn("не блокировка сети", result["explanation"])

    def test_403_challenge_uses_fallback_url_to_confirm_availability(self):
        primary = _FakeResponse(
            403,
            headers={"cf-mitigated": "challenge"},
            content=b"Just a moment...",
        )
        fallback = _FakeResponse(200, content=b"icon")
        service = _service(
            [200, 403], fallback_urls=["https://example.com/favicon.ico"]
        )

        with patch.object(
            self.checker, "_request", side_effect=[primary, fallback]
        ) as mocked:
            result = self.checker.check_service(service)

        self.assertTrue(result["success"], result)
        self.assertTrue(result["http_response_received"], result)
        self.assertEqual(result["availability"], "available")
        self.assertTrue(result["availability_confirmed"], result)
        self.assertTrue(result["unlocked"], result)
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["primary_status_code"], 403)
        self.assertEqual(result["fallback_url"], "https://example.com/favicon.ico")
        self.assertTrue(result["bot_challenge"])
        self.assertIn("резервный URL", result["explanation"])
        self.assertIn("HTTP 403", result["evidence"])
        self.assertEqual(mocked.call_count, 2)

    def test_2xx_bot_challenge_is_not_confirmed_available(self):
        response = _FakeResponse(
            200,
            headers={"cf-mitigated": "challenge"},
            content=b"<title>Just a moment...</title>",
        )

        with patch.object(self.checker, "_request", return_value=response):
            result = self.checker.check_service(_service([200]))

        self.assertTrue(result["http_response_received"], result)
        self.assertEqual(result["status_group"], "2xx")
        self.assertEqual(result["availability"], "bot_challenge")
        self.assertFalse(result["availability_confirmed"])
        self.assertFalse(result["unlocked"])
        self.assertTrue(result["bot_challenge"])
        self.assertIn("не подтверждена", result["explanation"])

    def test_2xx_turnstile_widget_text_stays_available(self):
        response = _FakeResponse(
            200,
            headers={},
            content=b"<div>Verify you are human</div>",
        )

        with patch.object(self.checker, "_request", return_value=response):
            result = self.checker.check_service(_service([200]))

        self.assertEqual(result["availability"], "available")
        self.assertTrue(result["availability_confirmed"])
        self.assertFalse(result["bot_challenge"])

    def test_2xx_challenge_title_without_header_is_not_confirmed(self):
        response = _FakeResponse(
            200,
            headers={},
            content=b"<title>Just a moment...</title>",
        )

        with patch.object(self.checker, "_request", return_value=response):
            result = self.checker.check_service(_service([200]))

        self.assertEqual(result["availability"], "bot_challenge")
        self.assertFalse(result["availability_confirmed"])
        self.assertTrue(result["bot_challenge"])

    def test_fallback_2xx_with_bot_body_does_not_confirm(self):
        primary = _FakeResponse(
            403,
            headers={"cf-mitigated": "challenge"},
            content=b"Just a moment...",
        )
        fallback = _FakeResponse(
            200,
            headers={},
            content=b"<title>Just a moment...</title>",
        )
        service = _service(
            [200, 403], fallback_urls=["https://example.com/favicon.ico"]
        )

        with patch.object(
            self.checker, "_request", side_effect=[primary, fallback]
        ) as mocked:
            result = self.checker.check_service(service)

        self.assertEqual(result["availability"], "access_denied")
        self.assertFalse(result["availability_confirmed"])
        self.assertEqual(result["status_code"], 403)
        self.assertIsNone(result["fallback_url"])
        self.assertEqual(mocked.call_count, 2)

    def test_non_challenge_403_does_not_probe_fallback(self):
        response = _FakeResponse(403, content=b"<h1>Forbidden</h1>")
        service = _service([200, 403], fallback_urls=["https://example.com/favicon.ico"])

        with patch.object(
            self.checker, "_request", return_value=response
        ) as mocked:
            result = self.checker.check_service(service)

        self.assertEqual(result["availability"], "access_denied")
        self.assertFalse(result["availability_confirmed"])
        self.assertFalse(result["bot_challenge"])
        self.assertIsNone(result["fallback_url"])
        self.assertEqual(mocked.call_count, 1)

    def test_fallback_is_not_probed_when_primary_is_available(self):
        response = _FakeResponse(200, content=b"ok")
        service = _service([200], fallback_urls=["https://example.com/favicon.ico"])

        with patch.object(
            self.checker, "_request", return_value=response
        ) as mocked:
            result = self.checker.check_service(service)

        self.assertEqual(result["availability"], "available")
        self.assertEqual(result["primary_status_code"], 200)
        self.assertIsNone(result["fallback_url"])
        self.assertEqual(mocked.call_count, 1)

    def test_fallback_tries_next_url_when_first_is_not_available(self):
        primary = _FakeResponse(
            403,
            headers={"cf-mitigated": "challenge"},
            content=b"Just a moment...",
        )
        first = _FakeResponse(403, content=b"Just a moment...")
        second = _FakeResponse(200, content=b"User-agent: *")
        service = _service(
            [200, 403],
            fallback_urls=[
                "https://example.com/favicon.ico",
                "https://example.com/robots.txt",
            ],
        )

        with patch.object(
            self.checker, "_request", side_effect=[primary, first, second]
        ) as mocked:
            result = self.checker.check_service(service)

        self.assertEqual(result["availability"], "available")
        self.assertTrue(result["availability_confirmed"], result)
        self.assertEqual(result["fallback_url"], "https://example.com/robots.txt")
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["primary_status_code"], 403)
        self.assertEqual(mocked.call_count, 3)

    def test_bot_challenge_is_detected_by_body_without_headers(self):
        response = _FakeResponse(
            403,
            headers={},
            content=b"<h1>Checking your browser</h1>",
        )

        self.assertTrue(self.checker._is_bot_challenge(response))

    def test_plain_403_is_not_marked_as_bot_challenge(self):
        response = _FakeResponse(403, headers={}, content=b"<h1>Forbidden</h1>")

        self.assertFalse(self.checker._is_bot_challenge(response))

    def test_failed_fallback_keeps_honest_403_result(self):
        primary = _FakeResponse(
            403,
            headers={"cf-mitigated": "challenge"},
            content=b"Just a moment...",
        )
        fallback = _FakeResponse(503)
        service = _service(
            [200, 403], fallback_urls=["https://example.com/favicon.ico"]
        )

        with patch.object(self.checker, "_request", side_effect=[primary, fallback]):
            result = self.checker.check_service(service)

        self.assertTrue(result["success"], result)
        self.assertEqual(result["status_code"], 403)
        self.assertEqual(result["availability"], "access_denied")
        self.assertFalse(result["availability_confirmed"])
        self.assertTrue(result["bot_challenge"])
        self.assertIsNone(result["fallback_url"])

    def test_fallback_request_error_does_not_become_connection_error(self):
        primary = _FakeResponse(
            403,
            headers={"cf-mitigated": "challenge"},
            content=b"Just a moment...",
        )
        service = _service(
            [200, 403], fallback_urls=["https://example.com/favicon.ico"]
        )

        with patch.object(
            self.checker,
            "_request",
            side_effect=[
                primary,
                requests.exceptions.ReadTimeout("read timed out"),
            ],
        ):
            result = self.checker.check_service(service)

        self.assertTrue(result["success"], result)
        self.assertTrue(result["http_response_received"])
        self.assertEqual(result["connection"], "ok")
        self.assertEqual(result["status_code"], 403)
        self.assertEqual(result["availability"], "access_denied")
        self.assertFalse(result["availability_confirmed"])

    def test_unexpected_fallback_error_keeps_primary_403(self):
        primary = _FakeResponse(
            403,
            headers={"cf-mitigated": "challenge"},
            content=b"Just a moment...",
        )
        service = _service(
            [200, 403], fallback_urls=["https://example.com/favicon.ico"]
        )

        with patch.object(
            self.checker,
            "_request",
            side_effect=[primary, RuntimeError("boom")],
        ):
            result = self.checker.check_service(service)

        self.assertTrue(result["success"], result)
        self.assertEqual(result["status_code"], 403)
        self.assertEqual(result["availability"], "access_denied")
        self.assertFalse(result["availability_confirmed"])
        self.assertTrue(result["bot_challenge"])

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
