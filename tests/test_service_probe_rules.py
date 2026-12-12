"""Декларативные правила проверки сервисов: URL, тело, страна и геоблок.

Сеть не используется: ответы подменяются заглушками. Тесты фиксируют, что
геоблок по редиректу/телу не превращается в «Доступен», страна извлекается
по country_regex из уже ограниченного тела, а 401/403/429 остаются честными
HTTP-ответами без подмены доступностью.
"""

import re
import unittest
from unittest.mock import patch

import requests

from checker import Checker, service_country_from_headers
from config import ServiceConfigError, config, validate_service_entry


class _FakeResponse:
    """Минимальный HTTP-ответ: статус, заголовки, тело, URL и история."""

    def __init__(
        self,
        status_code=200,
        headers=None,
        content=b"",
        url="https://example.com/one",
        history=None,
        encoding=None,
    ):
        self.status_code = status_code
        self.headers = dict(headers or {})
        self._content = content
        self.url = url
        self.history = list(history or [])
        if encoding is not None:
            self.encoding = encoding


class _StreamingResponse:
    """Потоковая заглушка requests.Response для проверки лимита тела."""

    def __init__(self, status_code=200, chunks=(), headers=None, url="https://example.com/one"):
        self.status_code = status_code
        self.headers = dict(headers or {})
        self._chunks = list(chunks)
        self._content = False
        self._content_consumed = False
        self.url = url
        self.history = []
        self.read_chunks = []
        self.closed = False

    def iter_content(self, chunk_size=1):
        for chunk in self._chunks:
            self.read_chunks.append(chunk)
            yield chunk

    def close(self):
        self.closed = True


class _FakeSession:
    def __init__(self, response):
        self.response = response

    def request(self, **kwargs):
        return self.response

    def close(self):
        pass


def _service(**overrides):
    service = {
        "id": "one",
        "name": "Service one",
        "url": "https://example.com/one",
        "method": "GET",
        "expected_statuses": [200],
    }
    service.update(overrides)
    return service


class ServiceRuleConfigTests(unittest.TestCase):
    def test_optional_rules_have_safe_defaults(self):
        result = validate_service_entry(_service())

        self.assertIsNone(result["probe_url"])
        self.assertIsNone(result["secondary_url"])
        self.assertEqual(result["blocked_url_patterns"], [])
        self.assertEqual(result["blocked_body_patterns"], [])
        self.assertIsNone(result["country_regex"])

    def test_declarative_rules_are_normalized(self):
        entry = _service(
            probe_url="  https://example.com/probe  ",
            secondary_url="https://example.com/secondary",
            blocked_url_patterns=[" /unavailable ", "/unavailable", "/region-blocked"],
            blocked_body_patterns=["not available in your country"],
            country_regex=r"loc=([A-Z]{2})",
        )

        result = validate_service_entry(entry)

        self.assertEqual(result["probe_url"], "https://example.com/probe")
        self.assertEqual(result["secondary_url"], "https://example.com/secondary")
        self.assertEqual(
            result["blocked_url_patterns"], ["/unavailable", "/region-blocked"]
        )
        self.assertEqual(
            result["blocked_body_patterns"], ["not available in your country"]
        )
        self.assertEqual(result["country_regex"], r"loc=([A-Z]{2})")

    def test_invalid_rule_fields_are_rejected(self):
        cases = {
            "relative probe": {"probe_url": "example.com/probe"},
            "empty probe": {"probe_url": "   "},
            "bad secondary": {"secondary_url": "ftp://example.com/x"},
            "patterns not list": {"blocked_body_patterns": "not available"},
            "pattern not string": {"blocked_url_patterns": [123]},
            "empty pattern": {"blocked_body_patterns": ["  "]},
            "regex not string": {"country_regex": 42},
            "regex does not compile": {"country_regex": "([A-Z"},
            "regex without group": {"country_regex": r"loc=[A-Z]{2}"},
        }

        for label, fields in cases.items():
            with self.subTest(label):
                with self.assertRaises(ServiceConfigError):
                    validate_service_entry(_service(**fields))

    def test_shipped_services_have_working_probe_rules(self):
        services = {item["id"]: validate_service_entry(item) for item in config.SERVICES}

        for service_id in ("openai", "claude", "gemini", "youtube", "netflix"):
            with self.subTest(service_id=service_id):
                self.assertTrue(services[service_id]["probe_url"].startswith("https://"))

        youtube = services["youtube"]
        self.assertIsNotNone(youtube["country_regex"])
        re.compile(youtube["country_regex"])

        netflix = services["netflix"]
        self.assertTrue(netflix["secondary_url"].startswith("https://"))
        self.assertIn("/unavailable", netflix["blocked_url_patterns"])
        self.assertTrue(netflix["blocked_body_patterns"])


class GeoBlockRuleTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def _check(self, response, **service_fields):
        with patch.object(self.checker, "_request", return_value=response):
            return self.checker.check_service(_service(**service_fields))

    def test_redirect_to_unavailable_is_region_blocked(self):
        response = _FakeResponse(
            200,
            url="https://www.netflix.com/unavailable",
            content=b"<html>Unavailable</html>",
        )
        result = self._check(
            response,
            blocked_url_patterns=["/unavailable"],
            expected_statuses=[200, 404],
        )

        self.assertTrue(result["success"], result)
        self.assertTrue(result["http_response_received"], result)
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["availability"], "region_blocked")
        self.assertTrue(result["region_blocked"])
        self.assertFalse(result["availability_confirmed"])
        self.assertFalse(result["unlocked"])
        self.assertIn("регион", result["explanation"].lower())

    def test_redirect_history_url_pattern_is_region_blocked(self):
        history = [
            _FakeResponse(302, url="https://www.netflix.com/title/1/unavailable"),
        ]
        response = _FakeResponse(200, url="https://www.netflix.com/browse", history=history)
        result = self._check(
            response,
            blocked_url_patterns=["/unavailable"],
        )

        self.assertEqual(result["availability"], "region_blocked")
        self.assertFalse(result["availability_confirmed"])

    def test_blocked_body_pattern_is_region_blocked(self):
        response = _FakeResponse(
            200,
            content=b'{"code":-10403,"message":"Region restricted"}',
        )
        result = self._check(
            response,
            blocked_body_patterns=['"code":-10403'],
        )

        self.assertEqual(result["status_group"], "2xx")
        self.assertEqual(result["availability"], "region_blocked")
        self.assertFalse(result["availability_confirmed"])
        self.assertTrue(result["region_blocked"])

    def test_technical_pattern_inside_script_or_attribute_is_detected(self):
        response = _FakeResponse(
            200,
            content=(
                b'<html><body><div id="app-unavailable-in-region">'
                b'<script>const route = "app-unavailable-in-region";</script>'
                b"</div></body></html>"
            ),
        )
        result = self._check(
            response,
            blocked_body_patterns=["app-unavailable-in-region"],
        )

        self.assertEqual(result["availability"], "region_blocked")
        self.assertFalse(result["availability_confirmed"])

    def test_phrase_inside_script_alone_is_not_treated_as_visible_block(self):
        response = _FakeResponse(
            200,
            content=(
                b"<html><body><h1>Welcome</h1>"
                b"<script>const msg = 'not available in your country';</script>"
                b"</body></html>"
            ),
        )
        result = self._check(
            response,
            blocked_body_patterns=["not available in your country"],
        )

        self.assertEqual(result["availability"], "available")
        self.assertTrue(result["availability_confirmed"])
        self.assertFalse(result["region_blocked"], result)

    def test_plain_body_without_marker_stays_available(self):
        result = self._check(
            _FakeResponse(200, content=b"<html>Welcome</html>"),
            blocked_body_patterns=['"code":-10403'],
            blocked_url_patterns=["/unavailable"],
        )

        self.assertEqual(result["availability"], "available")
        self.assertTrue(result["availability_confirmed"])

    def test_openai_unsupported_country_403_is_geo_block_not_waf(self):
        entry = next(
            item for item in config.SERVICES if item["id"] == "openai"
        )
        response = _FakeResponse(
            403,
            content=(
                b'{"error":{"code":"unsupported_country_region_territory",'
                b'"message":"Country not supported"}}'
            ),
        )
        with patch.object(self.checker, "_request", return_value=response):
            result = self.checker.check_service(entry)

        self.assertEqual(result["availability"], "region_blocked")
        self.assertFalse(result["availability_confirmed"])
        self.assertFalse(result["bot_challenge"], result)

    def test_401_auth_challenge_stays_auth_required(self):
        response = _FakeResponse(
            401,
            headers={"WWW-Authenticate": 'Bearer realm="OpenAI API"'},
            content=b'{"error":{"message":"Missing bearer authentication in header"}}',
        )
        result = self._check(response, expected_statuses=[200, 401])

        self.assertEqual(result["availability"], "auth_required")
        self.assertTrue(result["auth_challenge"])
        self.assertFalse(result["availability_confirmed"])

    def test_403_waf_is_not_reported_as_available(self):
        response = _FakeResponse(
            403,
            headers={"cf-mitigated": "challenge"},
            content=b"<title>Just a moment...</title>",
        )
        result = self._check(response, expected_statuses=[200, 403])

        self.assertEqual(result["availability"], "access_denied")
        self.assertTrue(result["bot_challenge"])
        self.assertFalse(result["availability_confirmed"])

    def test_429_is_rate_limited_not_available(self):
        result = self._check(_FakeResponse(429))

        self.assertEqual(result["status_group"], "429")
        self.assertEqual(result["availability"], "rate_limited")
        self.assertFalse(result["availability_confirmed"])


class ServiceCountryRegexTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def _check(self, response, **service_fields):
        with patch.object(self.checker, "_request", return_value=response):
            return self.checker.check_service(_service(**service_fields))

    def test_country_from_cdn_trace_body(self):
        response = _FakeResponse(
            200,
            content=b"fl=abc123\nh=example.com\nip=203.0.113.9\nloc=DE\nts=1\n",
        )
        result = self._check(response, country_regex=r"loc=([A-Z]{2})")

        self.assertEqual(result["country"], "DE")
        self.assertEqual(result["country_source"], "service")

    def test_country_from_json_inside_script(self):
        response = _FakeResponse(
            200,
            content=b'<script>var cfg={"countryCode":"US","x":1};</script>',
        )
        result = self._check(
            response, country_regex=r'"countryCode"\s*:\s*"([A-Za-z]{2})"'
        )

        self.assertEqual(result["country"], "US")
        self.assertEqual(result["country_source"], "service")

    def test_header_country_wins_over_body_regex(self):
        response = _FakeResponse(
            200,
            headers={"cf-ipcountry": "SG"},
            content=b"loc=DE",
        )
        result = self._check(response, country_regex=r"loc=([A-Z]{2})")

        self.assertEqual(result["country"], "SG")
        self.assertEqual(result["country_source"], "service")

    def test_country_from_redirect_header(self):
        history = [_FakeResponse(302, headers={"cf-ipcountry": "FR"})]
        response = _FakeResponse(200, history=history, content=b"ok")
        result = self._check(response)

        self.assertEqual(result["country"], "FR")
        self.assertEqual(result["country_source"], "service")

    def test_invalid_country_value_is_not_guessed(self):
        response = _FakeResponse(200, content=b"loc=XX")
        result = self._check(response, country_regex=r"loc=([A-Z]{2})")

        self.assertIsNone(result["country"])
        self.assertIsNone(result["country_source"])

    def test_service_country_from_headers_still_works(self):
        self.assertEqual(
            service_country_from_headers({"x-vercel-ip-country": "ca"}), "CA"
        )


class ProbeUrlTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def test_probe_url_overrides_legacy_url(self):
        response = _FakeResponse(200, content=b"ok")
        service = _service(
            url="https://example.com/legacy",
            probe_url="https://example.com/probe",
        )
        with patch.object(
            self.checker, "_request", return_value=response
        ) as mocked:
            self.checker.check_service(service)

        self.assertEqual(mocked.call_args[0][1], "https://example.com/probe")

    def test_browser_headers_are_sent(self):
        headers = self.checker._service_headers()

        self.assertIn("Mozilla/5.0", headers["User-Agent"])
        self.assertTrue(headers["Accept"].startswith("text/html"))
        self.assertEqual(headers["Accept-Language"], "en-US,en;q=0.9")


class BodyMarkerLimitTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)
        self._saved = {
            "MAX_RESPONSE_BYTES": config.MAX_RESPONSE_BYTES,
            "RETRY_ATTEMPTS": config.RETRY_ATTEMPTS,
            "RETRY_BACKOFF": config.RETRY_BACKOFF,
        }
        config.RETRY_ATTEMPTS = 1
        config.RETRY_BACKOFF = 0.0

    def tearDown(self):
        self.checker.close()
        for key, value in self._saved.items():
            setattr(config, key, value)

    def _check(self, response, **service_fields):
        with patch.object(
            self.checker, "_new_session", return_value=_FakeSession(response)
        ):
            return self.checker.check_service(_service(**service_fields))

    def test_marker_after_one_mib_is_not_read_and_not_detected(self):
        limit = Checker.DEFAULT_MAX_RESPONSE_BYTES
        config.MAX_RESPONSE_BYTES = limit
        marker = b"not available in your country"
        response = _StreamingResponse(
            chunks=[b"x" * (limit + 64), marker]
        )

        result = self._check(
            response, blocked_body_patterns=["not available in your country"]
        )

        self.assertTrue(response._lockin_body_truncated)
        self.assertEqual(response._lockin_body_bytes, limit)
        self.assertLessEqual(len(response._content), limit)
        self.assertEqual(len(response.read_chunks), 1)
        self.assertEqual(result["availability"], "available")
        self.assertFalse(result["region_blocked"], result)

    def test_marker_within_one_mib_is_detected_with_truncated_body(self):
        limit = Checker.DEFAULT_MAX_RESPONSE_BYTES
        config.MAX_RESPONSE_BYTES = limit
        marker = b"not available in your country"
        response = _StreamingResponse(
            chunks=[marker, b"x" * (limit + 64)]
        )

        result = self._check(
            response, blocked_body_patterns=["not available in your country"]
        )

        self.assertTrue(response._lockin_body_truncated)
        self.assertEqual(response._lockin_body_bytes, limit)
        self.assertEqual(result["availability"], "region_blocked")
        self.assertFalse(result["availability_confirmed"])


class SecondaryUrlTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def _service(self):
        return _service(
            url="https://example.com/originals",
            probe_url="https://example.com/originals",
            secondary_url="https://example.com/full-catalog",
            expected_statuses=[200, 404],
        )

    def test_secondary_404_means_limited_catalog_not_full_access(self):
        primary = _FakeResponse(200, content=b"<html>Originals</html>")
        secondary = _FakeResponse(
            404, content=b"<html>Title not found</html>", url="https://example.com/full-catalog"
        )
        with patch.object(
            self.checker, "_request", side_effect=[primary, secondary]
        ) as mocked:
            result = self.checker.check_service(self._service())

        self.assertTrue(result["success"], result)
        self.assertEqual(result["primary_status_code"], 200)
        self.assertEqual(result["secondary_status_code"], 404)
        self.assertEqual(result["availability"], "region_blocked")
        self.assertTrue(result["region_blocked"], result)
        self.assertFalse(result["availability_confirmed"], result)
        self.assertIn("каталог", result["explanation"].lower())
        self.assertEqual(mocked.call_count, 2)

    def test_secondary_200_confirms_full_access(self):
        primary = _FakeResponse(200, content=b"Originals")
        secondary = _FakeResponse(200, content=b"Full catalog")
        with patch.object(
            self.checker, "_request", side_effect=[primary, secondary]
        ):
            result = self.checker.check_service(self._service())

        self.assertEqual(result["availability"], "available")
        self.assertTrue(result["availability_confirmed"])
        self.assertEqual(result["secondary_status_code"], 200)
        self.assertIn("полный доступ", result["evidence"])

    def test_secondary_403_keeps_primary_available_without_full_claim(self):
        primary = _FakeResponse(200, content=b"Originals")
        secondary = _FakeResponse(403, content=b"<html>Forbidden</html>")
        with patch.object(
            self.checker, "_request", side_effect=[primary, secondary]
        ):
            result = self.checker.check_service(self._service())

        self.assertEqual(result["availability"], "available")
        self.assertTrue(result["availability_confirmed"])
        self.assertIn("не подтверждён", result["evidence"])

    def test_secondary_network_error_keeps_primary_available(self):
        primary = _FakeResponse(200, content=b"Originals")
        with patch.object(
            self.checker,
            "_request",
            side_effect=[
                primary,
                requests.exceptions.ReadTimeout("read timed out"),
            ],
        ):
            result = self.checker.check_service(self._service())

        self.assertEqual(result["availability"], "available")
        self.assertTrue(result["availability_confirmed"])
        self.assertIsNone(result["secondary_status_code"])

    def test_secondary_is_not_probed_when_primary_is_not_available(self):
        primary = _FakeResponse(404, content=b"Missing")
        with patch.object(
            self.checker, "_request", return_value=primary
        ) as mocked:
            result = self.checker.check_service(self._service())

        self.assertEqual(result["availability"], "not_found")
        self.assertIsNone(result["secondary_status_code"])
        self.assertEqual(mocked.call_count, 1)


if __name__ == "__main__":
    unittest.main()
