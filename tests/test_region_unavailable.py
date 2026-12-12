"""Детектор фразы недоступности сервиса по стране в теле HTTP-ответа.

Сеть не используется: тела ответов подменяются заглушками. Тесты
фиксируют, что маркер находится в уже прочитанном (ограниченном) теле,
переживает HTML-разметку/сущности/регистр, а при срабатывании сервис не
считается доступным даже при HTTP 200.
"""

import unittest
from unittest.mock import patch

import main
from checker import Checker
from config import config

MARKER = (
    "Gemini пока не поддерживается в вашей стране. "
    "Мы сообщим, когда это изменится."
)
MARKER_HTML = (
    "<html><body><div class='banner'><b>GEMINI</b>&nbsp;\n"
    "ПОКА <span>не поддерживается</span>&nbsp;В ВАШЕЙ СТРАНЕ."
    "&#160;Мы сообщим, когда это изменится.</div></body></html>"
)


class _FakeResponse:
    """Минимальный HTTP-ответ: checker читает статус, заголовки и тело."""

    def __init__(self, status_code=200, headers=None, content=b"", encoding=None):
        self.status_code = status_code
        self.headers = dict(headers or {})
        self._content = content
        if encoding is not None:
            self.encoding = encoding


class _StreamingResponse:
    """Потоковая заглушка requests.Response для проверки лимита тела."""

    def __init__(self, status_code=200, chunks=(), headers=None):
        self.status_code = status_code
        self.headers = dict(headers or {})
        self._chunks = list(chunks)
        self._content = False
        self._content_consumed = False
        self.closed = False

    def iter_content(self, chunk_size=1):
        for chunk in self._chunks:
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


def _service():
    return {
        "id": "gemini",
        "name": "Gemini",
        "url": "https://example.com/gemini",
        "method": "GET",
        "expected_statuses": [200],
    }


def _region_result():
    return {
        "id": "gemini",
        "name": "Gemini",
        "success": True,
        "unlocked": False,
        "status_code": 200,
        "latency_ms": 15,
        "connection": Checker.CONNECTION_OK,
        "connection_ok": True,
        "http_response_received": True,
        "status_group": "2xx",
        "availability": Checker.AVAILABILITY_REGION_BLOCKED,
        "availability_confirmed": False,
        "expected_status_match": True,
        "region_blocked": True,
        "explanation": (
            "Ограничено по региону (HTTP 200) — сервис сообщает, "
            "что недоступен в вашей стране"
        ),
        "evidence": "В теле HTTP-ответа найдена фраза о недоступности по стране",
        "country": None,
        "country_source": None,
        "error": None,
        "raw_error": None,
    }


class _FakeRunChecker:
    def __init__(self, service_result):
        self._service_result = service_result

    def get_ip_info(self):
        return {
            "success": True,
            "ip": "203.0.113.5",
            "city": "Test",
            "country": "DE",
            "org": "AS0 Test",
            "latency_ms": 1,
        }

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
        return dict(self._service_result)


class RegionMarkerDetectionTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def test_marker_with_html_entities_and_mixed_case(self):
        response = _FakeResponse(content=MARKER_HTML.encode("utf-8"))

        self.assertTrue(self.checker._region_unavailable_in_body(response))

    def test_utf8_marker_survives_wrong_declared_encoding(self):
        # requests для text/html без charset подставляет ISO-8859-1;
        # UTF-8-тело всё равно должно распознаваться.
        response = _FakeResponse(
            content=MARKER.encode("utf-8"), encoding="ISO-8859-1"
        )

        self.assertTrue(self.checker._region_unavailable_in_body(response))

    def test_non_utf8_body_uses_declared_encoding(self):
        response = _FakeResponse(
            content=MARKER.encode("windows-1251"), encoding="windows-1251"
        )

        self.assertTrue(self.checker._region_unavailable_in_body(response))

    def test_utf8_marker_survives_invalid_byte_and_wrong_encoding(self):
        # Один битый байт (или обрыв тела посреди символа) не должен
        # отправлять кириллицу в ISO-8859-1 и терять маркер.
        response = _FakeResponse(
            content=MARKER.encode("utf-8") + b"\xff",
            encoding="ISO-8859-1",
        )

        self.assertTrue(self.checker._region_unavailable_in_body(response))

    def test_typographic_apostrophe_matches_ascii_marker(self):
        response = _FakeResponse(
            content="Sorry, this service isn\u2019t available in your country."
            .encode("utf-8")
        )

        self.assertTrue(self.checker._region_unavailable_in_body(response))

    def test_script_bundle_text_is_not_treated_as_visible_page(self):
        # Строка i18n во встроенном script не означает, что страница
        # показала пользователю блокировку по стране.
        response = _FakeResponse(
            content=(
                b"<html><body><h1>Gemini</h1>"
                b"<script>const msg = 'not available in your country';</script>"
                b"<p>Welcome!</p></body></html>"
            )
        )

        self.assertFalse(self.checker._region_unavailable_in_body(response))

    def test_entity_escaped_tag_is_visible_text_not_markup(self):
        response = _FakeResponse(
            content=b"not available &lt;x&gt; in your country"
        )

        self.assertFalse(self.checker._region_unavailable_in_body(response))

    def test_many_unclosed_brackets_do_not_break_detection(self):
        response = _FakeResponse(content=b"<" * 200000)

        self.assertFalse(self.checker._region_unavailable_in_body(response))

    def test_plain_phrase_without_markup(self):
        response = _FakeResponse(content=MARKER.encode("utf-8"))

        self.assertTrue(self.checker._region_unavailable_in_body(response))

    def test_regular_page_is_not_marked(self):
        response = _FakeResponse(
            content=(
                b"<html><body><h1>Gemini</h1>"
                b"<p>Welcome! Ask anything.</p></body></html>"
            )
        )

        self.assertFalse(self.checker._region_unavailable_in_body(response))

    def test_truncated_html_does_not_raise(self):
        # Фраза обрывается на середине: детектор не должен падать из-за
        # незакрытых тегов и неполной сущности.
        response = _FakeResponse(
            content="<div><b>Gemini пока не под".encode("utf-8")
        )

        self.assertFalse(self.checker._region_unavailable_in_body(response))

    def test_non_text_body_is_ignored(self):
        self.assertFalse(
            self.checker._region_unavailable_in_body(_FakeResponse(content=None))
        )
        self.assertFalse(
            self.checker._region_unavailable_in_body(_FakeResponse(content=[]))
        )


class RegionMarkerClassificationTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def _check(self, response):
        with patch.object(self.checker, "_request", return_value=response):
            return self.checker.check_service(_service())

    def test_http_200_with_marker_is_not_available(self):
        result = self._check(
            _FakeResponse(content=MARKER_HTML.encode("utf-8"))
        )

        self.assertTrue(result["success"], result)
        self.assertTrue(result["http_response_received"], result)
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["status_group"], "2xx")
        self.assertEqual(result["availability"], "region_blocked")
        self.assertTrue(result["region_blocked"], result)
        self.assertFalse(result["availability_confirmed"], result)
        self.assertFalse(result["unlocked"], result)
        self.assertIn("регион", result["explanation"].lower())

    def test_plain_http_200_stays_available(self):
        result = self._check(
            _FakeResponse(content=b"<html><body>Welcome</body></html>")
        )

        self.assertEqual(result["availability"], "available")
        self.assertTrue(result["availability_confirmed"], result)
        self.assertTrue(result["unlocked"], result)
        self.assertFalse(result["region_blocked"], result)

    def test_http_403_with_marker_is_region_blocked(self):
        result = self._check(
            _FakeResponse(
                status_code=403,
                headers={"cf-mitigated": "challenge"},
                content=MARKER.encode("utf-8"),
            )
        )

        # Фраза о стране важнее антибот-эвристики и обычного 403.
        self.assertEqual(result["availability"], "region_blocked")
        self.assertFalse(result["availability_confirmed"], result)
        self.assertTrue(result["region_blocked"], result)


class RegionMarkerBodyLimitTests(unittest.TestCase):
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

    def _check(self, response):
        with patch.object(
            self.checker, "_new_session", return_value=_FakeSession(response)
        ):
            return self.checker.check_service(_service())

    def test_marker_within_limit_is_detected_even_if_body_truncated(self):
        config.MAX_RESPONSE_BYTES = 400
        body = MARKER.encode("utf-8") + b"x" * 1000
        response = _StreamingResponse(chunks=[body])

        result = self._check(response)

        # Маркер целиком попал в прочитанный лимит, хотя тело обрезано.
        self.assertTrue(response._lockin_body_truncated)
        self.assertEqual(result["availability"], "region_blocked")
        self.assertFalse(result["availability_confirmed"], result)
        self.assertLessEqual(len(response._content), 400)

    def test_marker_cut_by_limit_is_not_detected_and_does_not_crash(self):
        config.MAX_RESPONSE_BYTES = 60
        response = _StreamingResponse(chunks=[MARKER.encode("utf-8")])

        result = self._check(response)

        # Маркер обрезан: честно не срабатываем и не падаем.
        self.assertTrue(response._lockin_body_truncated)
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["availability"], "available")
        self.assertFalse(result["region_blocked"], result)

    def test_declared_length_over_limit_reads_nothing_and_does_not_crash(self):
        config.MAX_RESPONSE_BYTES = 100
        response = _StreamingResponse(
            chunks=[MARKER.encode("utf-8")],
            headers={"Content-Length": "5000"},
        )

        result = self._check(response)

        # Тело не читалось — детектору нечего анализировать, падения нет.
        self.assertEqual(response._content, b"")
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["availability"], "available")
        self.assertFalse(result["region_blocked"], result)


class RegionStatusInSummaryTests(unittest.TestCase):
    """Сквозная проверка Api._run_check → строка статуса и сводка UI."""

    def _run(self):
        checker = _FakeRunChecker(_region_result())
        with patch.object(
            main, "validated_services", return_value=[{"id": "gemini", "name": "Gemini"}]
        ):
            return main.Api()._run_check(
                checker, "direct", "direct", "run-region"
            )

    def test_status_and_summary_do_not_claim_availability(self):
        payload = self._run()

        self.assertEqual(len(payload["results"]), 1)
        service = payload["results"][0]
        self.assertEqual(service["status"], "Ограничено по региону (HTTP 200)")
        self.assertEqual(service["badge"], "badge-warning")
        self.assertEqual(service["availability"], "region_blocked")
        self.assertTrue(service["region_blocked"])
        self.assertFalse(service["availability_confirmed"])
        self.assertFalse(service["unlocked"])

        summary = payload["summary"]
        self.assertEqual(summary["level"], "warning")
        self.assertFalse(summary["errors"])
        self.assertIn("регион", summary["detail"].lower())
        kinds = [item["kind"] for item in summary["warnings"]]
        self.assertIn("services_region", kinds)
        region_warning = [
            item for item in summary["warnings"]
            if item["kind"] == "services_region"
        ][0]
        self.assertIn("Gemini", region_warning["text"])
        self.assertIn("не подтверждена", region_warning["text"])


if __name__ == "__main__":
    unittest.main()
