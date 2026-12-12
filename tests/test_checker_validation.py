"""Итерация v1.3: защита от битых SERVICES, вложенного JSON и сдвига часов.

Проверки не ходят в сеть: HTTP-запросы подменяются, а сервисы с битой
записью отбраковываются до обращения к сети.
"""

import unittest
from unittest.mock import patch

import requests

from checker import Checker
from config import (
    ServiceConfigError,
    config,
    validate_service_entry,
    validated_services,
)


class _FakeResponse:
    """Минимальный ответ requests для проверки разбора JSON."""

    def __init__(self, payload=None, json_error=None, status_code=200):
        self._payload = payload
        self._json_error = json_error
        self.status_code = status_code

    def json(self):
        if self._json_error is not None:
            raise self._json_error
        return self._payload


def _valid_service(service_id="one"):
    return {
        "id": service_id,
        "name": f"Service {service_id}",
        "url": f"https://example.com/{service_id}",
        "method": "GET",
        "expected_statuses": [200],
    }


class ServiceConfigValidationTests(unittest.TestCase):
    def test_valid_entry_is_normalized(self):
        entry = {
            "id": "  one  ",
            "name": "  One  ",
            "url": "  https://example.com/one  ",
            "method": " get ",
            "expected_statuses": [200, 200, 403],
        }

        result = validate_service_entry(entry)

        self.assertEqual(result["id"], "one")
        self.assertEqual(result["name"], "One")
        self.assertEqual(result["url"], "https://example.com/one")
        self.assertEqual(result["method"], "GET")
        self.assertEqual(result["expected_statuses"], [200, 403])

    def test_defaults_fill_optional_fields(self):
        result = validate_service_entry(_valid_service())

        self.assertEqual(result["method"], "GET")
        self.assertEqual(result["expected_statuses"], [200])
        self.assertEqual(result["fallback_urls"], [])

    def test_fallback_urls_are_normalized(self):
        entry = _valid_service()
        entry["fallback_urls"] = [
            "  https://example.com/favicon.ico  ",
            "https://example.com/robots.txt",
            "https://example.com/favicon.ico",
        ]

        result = validate_service_entry(entry)

        self.assertEqual(
            result["fallback_urls"],
            [
                "https://example.com/favicon.ico",
                "https://example.com/robots.txt",
            ],
        )

    def test_none_fallback_urls_are_normalized_to_empty_list(self):
        entry = _valid_service()
        entry["fallback_urls"] = None

        result = validate_service_entry(entry)

        self.assertEqual(result["fallback_urls"], [])

    def test_invalid_fallback_urls_are_rejected(self):
        cases = [
            "https://example.com/favicon.ico",
            ["example.com/favicon.ico"],
            ["ftp://example.com/favicon.ico"],
            ["https://"],
            ["https://exa mple.com/favicon.ico"],
            [123],
        ]

        for fallback_urls in cases:
            with self.subTest(fallback_urls=fallback_urls):
                entry = _valid_service()
                entry["fallback_urls"] = fallback_urls
                with self.assertRaises(ServiceConfigError):
                    validate_service_entry(entry)

    def test_claude_service_has_fallback_probe_urls(self):
        claude = next(
            item for item in config.SERVICES if item.get("id") == "claude"
        )
        normalized = validate_service_entry(claude)

        self.assertIn("200", [str(code) for code in normalized["expected_statuses"]])
        self.assertIn("403", [str(code) for code in normalized["expected_statuses"]])
        self.assertTrue(normalized["fallback_urls"])
        for url in normalized["fallback_urls"]:
            self.assertTrue(url.startswith("https://claude.ai/"), url)

    def test_invalid_entries_are_rejected(self):
        cases = {
            "none": None,
            "string": "service",
            "empty": {},
            "empty id": {"id": " ", "name": "X", "url": "https://example.com"},
            "non-string id": {"id": 1, "name": "X", "url": "https://example.com"},
            "missing name": {"id": "x", "url": "https://example.com"},
            "non-string url": {"id": "x", "name": "X", "url": 123},
            "relative url": {"id": "x", "name": "X", "url": "example.com"},
            "ftp url": {"id": "x", "name": "X", "url": "ftp://example.com"},
            "empty host": {"id": "x", "name": "X", "url": "https://"},
            "bad port": {
                "id": "x",
                "name": "X",
                "url": "https://example.com:bad",
            },
            "space in url": {
                "id": "x",
                "name": "X",
                "url": "https://exa mple.com",
            },
            "bad method type": {
                "id": "x",
                "name": "X",
                "url": "https://example.com",
                "method": 1,
            },
            "body method": {
                "id": "x",
                "name": "X",
                "url": "https://example.com",
                "method": "GE T",
            },
            "statuses not list": {
                "id": "x",
                "name": "X",
                "url": "https://example.com",
                "expected_statuses": 200,
            },
            "statuses with string": {
                "id": "x",
                "name": "X",
                "url": "https://example.com",
                "expected_statuses": [200, "403"],
            },
            "statuses with bool": {
                "id": "x",
                "name": "X",
                "url": "https://example.com",
                "expected_statuses": [True],
            },
            "statuses empty": {
                "id": "x",
                "name": "X",
                "url": "https://example.com",
                "expected_statuses": [],
            },
        }

        for label, entry in cases.items():
            with self.subTest(label):
                with self.assertRaises(ServiceConfigError):
                    validate_service_entry(entry)

    def test_validated_services_skips_broken_and_duplicate_entries(self):
        entries = [
            _valid_service("one"),
            None,
            {"id": "bad", "name": "Bad", "url": "not-a-url"},
            _valid_service("two"),
            _valid_service("one"),
        ]

        result = validated_services(entries)

        self.assertEqual([item["id"] for item in result], ["one", "two"])

    def test_validated_services_handles_non_list_source(self):
        self.assertEqual(validated_services(object()), [])

    def test_check_all_services_skips_broken_entries(self):
        good = _valid_service("one")
        entries = [
            {"id": "broken", "name": "Broken", "url": "not-a-url"},
            good,
            {"id": "incomplete", "url": "https://example.com"},
        ]

        checker = Checker(mode="direct", proxy_url=None)
        try:
            with patch.object(config, "SERVICES", entries):
                with patch.object(
                    Checker,
                    "check_service",
                    side_effect=lambda cfg: {"id": cfg["id"]},
                ) as mocked:
                    result = checker.check_all_services()
        finally:
            checker.close()

        self.assertEqual(result, [{"id": "one"}])
        self.assertEqual(mocked.call_count, 1)

    def test_broken_service_returns_error_instead_of_raising(self):
        checker = Checker(mode="direct", proxy_url=None)
        try:
            result = checker.check_service(
                {"id": "broken", "name": "Broken", "url": "not-a-url"}
            )
        finally:
            checker.close()

        self.assertFalse(result["success"])
        self.assertFalse(result["unlocked"])
        self.assertEqual(result["id"], "broken")
        self.assertEqual(result["status_code"], 0)
        self.assertIsNone(result["latency_ms"])
        self.assertIn("Некорректная запись сервиса", result["error"])

    def test_non_dict_service_returns_error_instead_of_raising(self):
        checker = Checker(mode="direct", proxy_url=None)
        try:
            result = checker.check_service(None)
        finally:
            checker.close()

        self.assertFalse(result["success"])
        self.assertIsNone(result["id"])
        self.assertIn("Некорректная запись сервиса", result["error"])


class NestedJsonValidationTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def _get_ip(self, response):
        with patch.object(self.checker, "_request", return_value=response):
            return self.checker.get_ip_info()

    def _get_dns(self, response):
        with patch.object(self.checker, "_request", return_value=response):
            return self.checker._dns_probe(None)

    def test_ip_payload_not_a_dict_is_rejected(self):
        for payload in ([], "text", 42, None):
            with self.subTest(payload=payload):
                result = self._get_ip(_FakeResponse(payload))

                self.assertFalse(result["success"], result)
                self.assertEqual(
                    result["error"], "ipinfo.io вернул неожиданный формат ответа"
                )

    def test_ip_payload_invalid_json_is_rejected(self):
        result = self._get_ip(
            _FakeResponse(json_error=ValueError("invalid JSON"))
        )

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "ipinfo.io вернул некорректный JSON")

    def test_ip_payload_requests_json_error_is_rejected(self):
        error = requests.exceptions.JSONDecodeError("bad", "", 0)

        result = self._get_ip(_FakeResponse(json_error=error))

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "ipinfo.io вернул некорректный JSON")

    def test_scalar_helper_rejects_unexpected_types(self):
        self.assertEqual(Checker._as_text({"a": 1}), "")
        self.assertEqual(Checker._as_text(["a"]), "")
        self.assertEqual(Checker._as_text(True), "")
        self.assertEqual(Checker._as_text(float("nan")), "")
        self.assertEqual(Checker._as_text(float("inf")), "")
        self.assertEqual(Checker._as_text(123), "123")
        self.assertEqual(Checker._as_text("  text  "), "text")

    def test_ip_nested_values_do_not_crash(self):
        payload = {
            "ip": {"nested": "203.0.113.1"},
            "city": ["Test"],
            "region": None,
            "country": 123,
            "org": {"asn": "AS0"},
            "loc": ["0", "0"],
        }

        result = self._get_ip(_FakeResponse(payload))

        self.assertTrue(result["success"], result)
        self.assertEqual(result["ip"], "N/A")
        self.assertEqual(result["city"], "N/A")
        self.assertEqual(result["region"], "N/A")
        self.assertEqual(result["country"], "123")
        self.assertEqual(result["org"], "N/A")
        self.assertEqual(result["loc"], "N/A")

    def test_dns_payload_with_non_dict_nested_values_is_rejected(self):
        payloads = [
            {"dns": ["9.9.9.9"]},
            {"dns": "9.9.9.9"},
            {"dns": {"ip": {"value": "9.9.9.9"}}},
            {"dns": {"ip": []}},
            {"dns": None},
            None,
            [],
        ]

        for payload in payloads:
            with self.subTest(payload=payload):
                result = self._get_dns(_FakeResponse(payload))

                self.assertFalse(result["ok"], result)
                self.assertEqual(
                    result["error"], "DNS-сервис вернул некорректный ответ"
                )

    def test_dns_nested_geo_of_unexpected_type_is_ignored(self):
        response = _FakeResponse(
            {"dns": {"ip": "9.9.9.9", "geo": {"country": "US"}}}
        )

        result = self._get_dns(response)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["resolver"], "9.9.9.9")
        self.assertIsNone(result["resolver_geo"])


class LatencyMonotonicTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)
        self.response = _FakeResponse({"ip": "203.0.113.1"})

    def tearDown(self):
        self.checker.close()

    def test_ip_latency_uses_monotonic_clock(self):
        with patch.object(self.checker, "_request", return_value=self.response):
            with patch("checker.time.monotonic", side_effect=[100.0, 100.25]):
                result = self.checker.get_ip_info()

        self.assertTrue(result["success"], result)
        self.assertEqual(result["latency_ms"], 250)

    def test_dns_latency_uses_monotonic_clock(self):
        response = _FakeResponse(
            {"dns": {"ip": "9.9.9.9", "geo": "US"}}
        )
        with patch.object(self.checker, "_request", return_value=response):
            with patch("checker.time.monotonic", side_effect=[10.0, 10.5]):
                result = self.checker._dns_probe(None)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["latency_ms"], 500)

    def test_negative_elapsed_is_reported_as_zero(self):
        with patch.object(self.checker, "_request", return_value=self.response):
            with patch("checker.time.monotonic", side_effect=[100.0, 40.0]):
                result = self.checker.get_ip_info()

        self.assertTrue(result["success"], result)
        self.assertEqual(result["latency_ms"], 0)

    def test_latency_helper_handles_invalid_start_value(self):
        self.assertEqual(Checker._latency_ms("not-a-number"), 0)
        self.assertEqual(Checker._latency_ms(True), 0)
        self.assertEqual(Checker._latency_ms(10 ** 400), 0)


if __name__ == "__main__":
    unittest.main()
