"""P0.3: ограничение объёма читаемого тела HTTP-ответа.

Проверки не ходят в сеть: потоковый ответ подменяется заглушкой, которая
отдаёт заранее заданные куски тела. Тесты фиксируют, что тело читается не
больше лимита, остаток большого ответа не попадает в память, а HTTP-статус
по-прежнему классифицируется как в P0.2.
"""

import unittest
from unittest.mock import patch

import requests

from checker import Checker
from config import config


class _StreamingResponse:
    """Минимальная потоковая заглушка requests.Response."""

    def __init__(
        self,
        status_code=200,
        chunks=(),
        headers=None,
        raise_on_chunk=None,
    ):
        self.status_code = status_code
        self.headers = dict(headers or {})
        self._chunks = list(chunks)
        self._raise_on_chunk = raise_on_chunk
        self._content = False
        self._content_consumed = False
        self.read_chunks = []
        self.closed = False

    def iter_content(self, chunk_size=1):
        for index, chunk in enumerate(self._chunks):
            if (
                self._raise_on_chunk is not None
                and index >= self._raise_on_chunk
            ):
                raise requests.exceptions.ChunkedEncodingError(
                    "ответ оборван при чтении тела"
                )
            self.read_chunks.append(chunk)
            yield chunk

    def close(self):
        self.closed = True


class _FakeSession:
    def __init__(self, response):
        self.response = response
        self.request_kwargs = None
        self.closed = False

    def request(self, **kwargs):
        self.request_kwargs = kwargs
        return self.response

    def close(self):
        self.closed = True


def _service(status_code=200):
    return {
        "id": "one",
        "name": "Service one",
        "url": "https://example.com/one",
        "method": "GET",
        "expected_statuses": [status_code],
    }


class ResponseBodyLimitTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def test_body_within_limit_is_read_fully(self):
        response = _StreamingResponse(chunks=[b"abc", b"def"])

        body, truncated = self.checker._read_limited_body(response, 10)

        self.assertEqual(body, b"abcdef")
        self.assertFalse(truncated)
        self.assertEqual(response._lockin_body_bytes, 6)
        self.assertFalse(response._lockin_body_truncated)
        self.assertFalse(response.closed)
        self.assertEqual(response.read_chunks, [b"abc", b"def"])

    def test_body_over_limit_is_truncated_and_not_read_further(self):
        response = _StreamingResponse(
            chunks=[b"abc", b"def", b"ghi", b"jkl"]
        )

        body, truncated = self.checker._read_limited_body(response, 5)

        self.assertEqual(body, b"abcde")
        self.assertTrue(truncated)
        self.assertEqual(response._content, b"abcde")
        self.assertEqual(response._lockin_body_bytes, 5)
        self.assertTrue(response._lockin_body_truncated)
        # Третий кусок уже не должен читаться: лимит исчерпан.
        self.assertEqual(response.read_chunks, [b"abc", b"def"])
        self.assertTrue(response.closed)

    def test_declared_content_length_over_limit_skips_body_read(self):
        response = _StreamingResponse(
            chunks=[b"x" * 100],
            headers={"Content-Length": "100"},
        )

        body, truncated = self.checker._read_limited_body(response, 10)

        self.assertEqual(body, b"")
        self.assertTrue(truncated)
        self.assertEqual(response.read_chunks, [])
        self.assertTrue(response.closed)

    def test_broken_content_length_falls_back_to_streaming(self):
        response = _StreamingResponse(
            chunks=[b"abc"],
            headers={"Content-Length": "not-a-number"},
        )

        body, truncated = self.checker._read_limited_body(response, 10)

        self.assertEqual(body, b"abc")
        self.assertFalse(truncated)

    def test_invalid_config_limit_falls_back_to_safe_default(self):
        for value in (0, -5, None, "bad", True):
            with self.subTest(value=value):
                with patch.object(config, "MAX_RESPONSE_BYTES", value):
                    self.assertEqual(
                        self.checker._max_response_bytes(),
                        Checker.DEFAULT_MAX_RESPONSE_BYTES,
                    )

    def test_config_limit_is_used(self):
        with patch.object(config, "MAX_RESPONSE_BYTES", 1234):
            self.assertEqual(self.checker._max_response_bytes(), 1234)


class RequestBodyLimitIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)
        self._saved = {
            "MAX_RESPONSE_BYTES": config.MAX_RESPONSE_BYTES,
            "RETRY_ATTEMPTS": config.RETRY_ATTEMPTS,
            "RETRY_BACKOFF": config.RETRY_BACKOFF,
        }
        config.MAX_RESPONSE_BYTES = 8
        config.RETRY_ATTEMPTS = 1
        config.RETRY_BACKOFF = 0.0

    def tearDown(self):
        self.checker.close()
        for key, value in self._saved.items():
            setattr(config, key, value)

    def _check(self, response):
        session = _FakeSession(response)
        with patch.object(self.checker, "_new_session", return_value=session):
            result = self.checker.check_service(_service(response.status_code))
        return result, session

    def test_truncated_200_still_counts_as_available(self):
        response = _StreamingResponse(status_code=200, chunks=[b"x" * 64])

        result, session = self._check(response)

        self.assertTrue(result["success"], result)
        self.assertTrue(result["http_response_received"], result)
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["status_group"], "2xx")
        self.assertEqual(result["availability"], "available")
        self.assertTrue(result["availability_confirmed"])
        self.assertEqual(len(response._content), 8)
        self.assertTrue(response._lockin_body_truncated)
        # Лимит должен применяться и в боевом пути _request, а не только
        # при прямом вызове вспомогательной функции.
        self.assertTrue(session.request_kwargs["stream"])

    def test_truncated_401_keeps_auth_required_classification(self):
        response = _StreamingResponse(status_code=401, chunks=[b"x" * 64])

        result, _ = self._check(response)

        self.assertTrue(result["success"], result)
        self.assertTrue(result["http_response_received"], result)
        self.assertEqual(result["status_code"], 401)
        self.assertEqual(result["status_group"], "401")
        self.assertEqual(result["availability"], "auth_required")
        self.assertFalse(result["availability_confirmed"])
        self.assertTrue(response._lockin_body_truncated)

    def test_truncated_403_and_404_keep_their_groups(self):
        cases = {
            403: ("403", "access_denied"),
            404: ("404", "not_found"),
        }
        for status_code, (group, availability) in cases.items():
            with self.subTest(status_code=status_code):
                response = _StreamingResponse(
                    status_code=status_code, chunks=[b"x" * 64]
                )

                result, _ = self._check(response)

                self.assertTrue(result["http_response_received"], result)
                self.assertEqual(result["status_group"], group)
                self.assertEqual(result["availability"], availability)
                self.assertFalse(result["availability_confirmed"])

    def test_body_read_error_is_reported_as_connection_error(self):
        response = _StreamingResponse(
            status_code=200,
            chunks=[b"partial", b"rest"],
            raise_on_chunk=1,
        )

        result, _ = self._check(response)

        self.assertFalse(result["success"], result)
        self.assertFalse(result["http_response_received"], result)
        self.assertEqual(result["status_code"], 0)
        self.assertEqual(result["availability"], "request_error")
        self.assertEqual(result["connection"], "request_error")
        self.assertTrue(response.closed)


if __name__ == "__main__":
    unittest.main()
