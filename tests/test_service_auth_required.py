"""Кейс OpenAI / ChatGPT: HTTP 401 — штатная авторизация, а не сбой сети.

Проверки не ходят в сеть: ответ сервиса подменяется готовым объектом.
Тесты фиксируют фактическую причину: конфиг запрашивает защищённую
конечную точку API, которая без ключа отвечает 401 с WWW-Authenticate.
"""

import unittest
from unittest.mock import patch

from requests.structures import CaseInsensitiveDict

from checker import Checker
from config import config as app_config
from config import validate_service_entry
from main import Api


class _FakeResponse:
    """Минимальный HTTP-ответ: checker читает статус, заголовки и тело."""

    def __init__(self, status_code, headers=None, content=b""):
        self.status_code = status_code
        # Как у requests: имена заголовков регистронезависимы.
        self.headers = CaseInsensitiveDict(headers or {})
        self._content = content


def _openai_service():
    return {
        "id": "openai",
        "name": "ChatGPT / OpenAI",
        "url": "https://api.openai.com/v1/models",
        "method": "GET",
        "expected_statuses": [200, 401],
    }


class AuthRequiredClassificationTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def _check(self, response, service=None):
        with patch.object(self.checker, "_request", return_value=response):
            return self.checker.check_service(service or _openai_service())

    def test_openai_config_checks_protected_api_and_expects_401(self):
        openai = next(
            item for item in app_config.SERVICES if item.get("id") == "openai"
        )
        normalized = validate_service_entry(openai)

        self.assertEqual(
            normalized["url"], "https://api.openai.com/v1/models"
        )
        self.assertIn(401, normalized["expected_statuses"])

    def test_openai_401_is_auth_challenge_not_network_error(self):
        response = _FakeResponse(
            401,
            headers={"WWW-Authenticate": 'Bearer realm="OpenAI API"'},
            content=(
                b'{"error":{"message":"Missing bearer authentication in header",'
                b'"type":"invalid_request_error","code":null}}'
            ),
        )

        result = self._check(response)

        self.assertTrue(result["success"], result)
        self.assertTrue(result["connection_ok"], result)
        self.assertEqual(result["connection"], "ok")
        self.assertTrue(result["http_response_received"], result)
        self.assertEqual(result["status_code"], 401)
        self.assertEqual(result["status_group"], "401")
        self.assertEqual(result["availability"], "auth_required")
        self.assertFalse(result["availability_confirmed"], result)
        self.assertFalse(result["unlocked"], result)
        self.assertTrue(result["expected_status_match"], result)
        self.assertTrue(result["auth_challenge"], result)
        self.assertIn("штатная защита", result["explanation"])
        self.assertIn("не сетевая ошибка или блокировка", result["explanation"])
        self.assertIn("WWW-Authenticate", result["evidence"])

    def test_www_authenticate_header_alone_is_detected(self):
        response = _FakeResponse(
            401,
            headers={"WWW-Authenticate": 'Bearer realm="OpenAI API"'},
            content=b"",
        )

        result = self._check(response)

        self.assertTrue(result["auth_challenge"], result)
        self.assertIn("WWW-Authenticate", result["evidence"])

    def test_json_auth_markers_work_when_header_is_lost(self):
        response = _FakeResponse(
            401,
            headers={},
            content=b'{"error":{"code":"invalid_api_key",'
            b'"message":"Incorrect API key provided"}}',
        )

        result = self._check(response)

        self.assertTrue(result["auth_challenge"], result)
        self.assertEqual(result["availability"], "auth_required")
        self.assertFalse(result["availability_confirmed"], result)
        self.assertIn("запросом авторизации", result["evidence"])

    def test_plain_401_stays_generic_auth_required(self):
        response = _FakeResponse(401, headers={}, content=b"")

        result = self._check(response)

        self.assertEqual(result["availability"], "auth_required")
        self.assertFalse(result["availability_confirmed"], result)
        self.assertFalse(result["auth_challenge"], result)
        self.assertIn("Требуется авторизация", result["explanation"])

    def test_proxy_auth_header_is_not_treated_as_service_challenge(self):
        response = _FakeResponse(
            401,
            headers={"Proxy-Authenticate": 'Basic realm="proxy"'},
            content=b"",
        )

        result = self._check(response)

        self.assertFalse(result["auth_challenge"], result)
        self.assertEqual(result["availability"], "auth_required")

    def test_service_www_authenticate_wins_over_proxy_header(self):
        response = _FakeResponse(
            401,
            headers={
                "WWW-Authenticate": 'Bearer realm="OpenAI API"',
                "Proxy-Authenticate": 'Basic realm="proxy"',
            },
            content=b"",
        )

        result = self._check(response)

        self.assertTrue(result["auth_challenge"], result)
        self.assertIn("запросом авторизации", result["evidence"])

    def test_proxy_error_body_without_header_is_not_service_auth(self):
        response = _FakeResponse(
            401,
            headers={},
            content=b"<h1>Proxy Authentication Required</h1>",
        )

        result = self._check(response)

        self.assertFalse(result["auth_challenge"], result)
        self.assertEqual(result["availability"], "auth_required")

    def test_auth_required_does_not_become_confirmed_availability(self):
        response = _FakeResponse(
            401,
            headers={"WWW-Authenticate": 'Bearer realm="OpenAI API"'},
            content=b'{"error":{"message":"Missing bearer authentication"}}',
        )

        result = self._check(response)

        self.assertNotEqual(result["availability"], "available")
        self.assertFalse(result["availability_confirmed"], result)
        self.assertFalse(result["unlocked"], result)


class AuthRequiredSummaryTests(unittest.TestCase):
    def _summary(self, results):
        return Api._build_summary(
            {"success": True, "ip": "203.0.113.10"},
            {"success": True, "status": "ok", "detail": "резолверы различаются"},
            results,
        )

    def test_auth_challenge_is_warning_about_login_not_network_failure(self):
        summary = self._summary(
            [
                {
                    "id": "openai",
                    "name": "ChatGPT / OpenAI",
                    "status": "Сервис отвечает, нужен вход (401)",
                    "code": 401,
                    "availability": "auth_required",
                    "http_response_received": True,
                    "auth_challenge": True,
                }
            ]
        )

        self.assertEqual(summary["level"], "warning")
        self.assertTrue(summary["ok"], summary)
        self.assertEqual(summary["errors"], [])
        self.assertEqual(len(summary["warnings"]), 1)
        warning = summary["warnings"][0]
        self.assertEqual(warning["kind"], "services_auth")
        self.assertIn("требует авторизацию", warning["text"])
        self.assertIn("ChatGPT / OpenAI", warning["text"])
        self.assertIn("401", warning["text"])
        self.assertNotIn("не подтверждена", warning["text"])

    def test_real_timeout_is_still_an_error_not_auth(self):
        summary = self._summary(
            [
                {
                    "id": "openai",
                    "name": "ChatGPT / OpenAI",
                    "availability": "timeout",
                    "http_response_received": False,
                    "error": "Тайм-аут соединения",
                }
            ]
        )

        self.assertEqual(summary["level"], "error")
        self.assertFalse(summary["ok"])
        self.assertEqual(len(summary["errors"]), 1)
        self.assertIn("Тайм-аут соединения", summary["errors"][0]["text"])


if __name__ == "__main__":
    unittest.main()
