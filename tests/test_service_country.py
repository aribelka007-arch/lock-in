"""Тесты страны сервиса: разбор заголовков, код ISO и честный фолбэк.

Сеть не используется: ответы подменяются готовыми заглушками. Тесты
фиксируют, что страна берётся из явного заголовка сервиса, а при его
отсутствии — из страны IP-маршрута только при полученном HTTP-ответе.
"""

import unittest
from unittest.mock import patch

import requests

import main
from checker import (
    Checker,
    normalize_country_code,
    resolve_service_country,
    service_country_from_headers,
)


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


def _service_result(service_id, success=True, country=None):
    if success:
        return {
            "id": service_id,
            "name": service_id,
            "success": True,
            "status_code": 200,
            "availability": Checker.AVAILABILITY_AVAILABLE,
            "availability_confirmed": True,
            "latency_ms": 20,
            "connection": Checker.CONNECTION_OK,
            "connection_ok": True,
            "http_response_received": True,
            "status_group": "2xx",
            "explanation": "Доступен",
            "evidence": "HTTP 200",
            "country": country,
            "country_source": "service" if country else None,
            "error": None,
            "raw_error": None,
        }
    return {
        "id": service_id,
        "name": service_id,
        "success": False,
        "status_code": 0,
        "availability": Checker.AVAILABILITY_TIMEOUT,
        "availability_confirmed": False,
        "latency_ms": None,
        "connection": Checker.CONNECTION_TIMEOUT,
        "connection_ok": False,
        "http_response_received": False,
        "status_group": None,
        "explanation": "Тайм-аут",
        "evidence": "HTTP-ответ не получен",
        "country": None,
        "country_source": None,
        "error": "Тайм-аут",
        "raw_error": "ReadTimeout: timeout",
    }


class _FakeRunChecker:
    """Подменяет Checker в Api._run_check: сеть не используется."""

    def __init__(self, ip_info, services):
        self._ip_info = ip_info
        self._services = services

    def get_ip_info(self):
        return dict(self._ip_info)

    def check_dns(self):
        return {
            "success": True,
            "status": Checker.DNS_STATUS_OK,
            "mode": "direct",
            "mode_label": "системный (Direct)",
            "resolver": "1.1.1.1",
            "latency_ms": 5,
            "detail": "ok",
        }

    def check_service(self, cfg):
        return dict(self._services[cfg["id"]])


class NormalizeCountryCodeTests(unittest.TestCase):
    def test_two_letter_code_is_uppercased(self):
        self.assertEqual(normalize_country_code("de"), "DE")
        self.assertEqual(normalize_country_code("  us  "), "US")

    def test_country_names_and_long_codes_are_not_guessed(self):
        for value in ("Germany", "ROU", "USA", "Deutschland", "12", "g1"):
            with self.subTest(value=value):
                self.assertIsNone(normalize_country_code(value))

    def test_service_markers_are_not_countries(self):
        for value in ("XX", "T1", "ZZ", "AP", "A1", "A2", "O1", "EU", "UN"):
            with self.subTest(value=value):
                self.assertIsNone(normalize_country_code(value))

    def test_non_string_and_empty_values(self):
        for value in (None, "", "   ", False, 0, [], {}):
            with self.subTest(value=value):
                self.assertIsNone(normalize_country_code(value))

    def test_only_ascii_letters(self):
        self.assertIsNone(normalize_country_code("éé"))
        # «ß».upper() == «SS», но исходный символ не ASCII и не ISO-код.
        self.assertIsNone(normalize_country_code("ß"))


class ServiceCountryFromHeadersTests(unittest.TestCase):
    def test_cloudflare_header(self):
        self.assertEqual(
            service_country_from_headers({"cf-ipcountry": "de"}), "DE"
        )

    def test_header_name_is_case_insensitive(self):
        self.assertEqual(
            service_country_from_headers({"CF-IPCountry": "SG"}), "SG"
        )

    def test_invalid_header_is_skipped_in_favor_of_next(self):
        headers = {"cf-ipcountry": "XX", "x-country-code": "us"}
        self.assertEqual(service_country_from_headers(headers), "US")

    def test_unknown_values_and_missing_headers(self):
        self.assertIsNone(service_country_from_headers({"cf-ipcountry": "XX"}))
        self.assertIsNone(service_country_from_headers({"x-country": "N/A"}))
        self.assertIsNone(service_country_from_headers({}))
        self.assertIsNone(service_country_from_headers(None))
        self.assertIsNone(service_country_from_headers("not a mapping"))

    def test_non_string_header_value_does_not_crash(self):
        headers = {"cf-ipcountry": 42, "x-ip-country": "ca"}
        self.assertEqual(service_country_from_headers(headers), "CA")


class ResolveServiceCountryTests(unittest.TestCase):
    def test_service_header_wins_over_route(self):
        result = resolve_service_country("de", "US")
        self.assertEqual(result, {"country": "DE", "country_source": "service"})

    def test_route_country_is_used_as_fallback(self):
        result = resolve_service_country(None, "us")
        self.assertEqual(result, {"country": "US", "country_source": "route"})

    def test_invalid_reported_code_falls_back_to_route(self):
        result = resolve_service_country("XX", "sg")
        self.assertEqual(result, {"country": "SG", "country_source": "route"})

    def test_no_country_without_http_response(self):
        for reported, route in (("DE", "US"), (None, "US"), (None, None)):
            with self.subTest(reported=reported, route=route):
                result = resolve_service_country(
                    reported, route, response_received=False
                )
                self.assertEqual(
                    result, {"country": None, "country_source": None}
                )

    def test_both_missing_gives_honest_none(self):
        self.assertEqual(
            resolve_service_country(None, None),
            {"country": None, "country_source": None},
        )
        self.assertEqual(
            resolve_service_country("Germany", "Deutschland"),
            {"country": None, "country_source": None},
        )


class CheckServiceCountryTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def test_successful_response_reports_service_country(self):
        response = _FakeResponse(200, headers={"cf-ipcountry": "de"})
        with patch.object(self.checker, "_request", return_value=response):
            result = self.checker.check_service(_service())

        self.assertEqual(result["country"], "DE")
        self.assertEqual(result["country_source"], "service")

    def test_response_without_country_header_is_honest(self):
        response = _FakeResponse(200)
        with patch.object(self.checker, "_request", return_value=response):
            result = self.checker.check_service(_service())

        self.assertIsNone(result["country"])
        self.assertIsNone(result["country_source"])

    def test_fallback_response_country_is_used_when_primary_has_none(self):
        primary = _FakeResponse(
            403,
            headers={"cf-mitigated": "challenge"},
            content=b"Just a moment...",
        )
        fallback = _FakeResponse(200, headers={"cf-ipcountry": "ca"})
        service = _service(
            [200, 403], fallback_urls=["https://example.com/favicon.ico"]
        )

        with patch.object(
            self.checker, "_request", side_effect=[primary, fallback]
        ):
            result = self.checker.check_service(service)

        self.assertTrue(result["availability_confirmed"], result)
        self.assertEqual(result["country"], "CA")
        self.assertEqual(result["country_source"], "service")

    def test_connection_error_has_no_country(self):
        with patch.object(
            self.checker,
            "_request",
            side_effect=requests.exceptions.ConnectionError("boom"),
        ):
            result = self.checker.check_service(_service())

        self.assertFalse(result["http_response_received"])
        self.assertIsNone(result["country"])
        self.assertIsNone(result["country_source"])


class FormatResultCountryIntegrationTests(unittest.TestCase):
    """Сквозная проверка Api._run_check → результат для UI (без сети)."""

    def _run(self, service_results, ip_country="DE", ip_success=True):
        services = [
            {"id": service_id, "name": service_id}
            for service_id in service_results
        ]
        ip_info = (
            {"success": True, "ip": "203.0.113.5", "country": ip_country}
            if ip_success
            else {"success": False, "error": "Нет IP"}
        )
        checker = _FakeRunChecker(ip_info, service_results)
        with patch.object(main, "validated_services", return_value=services):
            payload = main.Api()._run_check(
                checker, "direct", "direct", "run-test"
            )
        return {item["id"]: item for item in payload["results"]}

    def test_service_header_country_and_route_fallback(self):
        results = self._run(
            {
                "with-header": _service_result("with-header", country="ca"),
                "no-header": _service_result("no-header"),
            }
        )

        self.assertEqual(results["with-header"]["country"], "CA")
        self.assertEqual(results["with-header"]["country_source"], "service")
        self.assertEqual(results["no-header"]["country"], "DE")
        self.assertEqual(results["no-header"]["country_source"], "route")

    def test_network_error_does_not_get_route_country(self):
        results = self._run(
            {"offline": _service_result("offline", success=False)}
        )

        self.assertIsNone(results["offline"]["country"])
        self.assertIsNone(results["offline"]["country_source"])

    def test_failed_ip_info_leaves_country_empty(self):
        results = self._run(
            {"no-header": _service_result("no-header")},
            ip_success=False,
        )

        self.assertIsNone(results["no-header"]["country"])
        self.assertIsNone(results["no-header"]["country_source"])


if __name__ == "__main__":
    unittest.main()
