"""Конкурентный прогон сервисов и точечный ретест одной строки.

Сеть не используется: Checker/сервисы подменяются заглушками. Тесты
фиксируют, что массовая проверка идёт параллельно, порядок строк сохраняется,
а повторная проверка одного сервиса не затирает остальные результаты и
пересчитывает сводку.
"""

import threading
import time
import unittest
from unittest.mock import patch

import main
from checker import Checker
from config import config


def _available_result(service_id, country=None):
    return {
        "id": service_id,
        "name": service_id,
        "success": True,
        "unlocked": True,
        "status_code": 200,
        "latency_ms": 10,
        "connection": Checker.CONNECTION_OK,
        "connection_ok": True,
        "http_response_received": True,
        "status_group": "2xx",
        "availability": Checker.AVAILABILITY_AVAILABLE,
        "availability_confirmed": True,
        "expected_status_match": True,
        "region_blocked": False,
        "country": country,
        "country_source": "service" if country else None,
        "bot_challenge": False,
        "auth_challenge": False,
        "explanation": "Доступен (HTTP 200)",
        "evidence": "Получен HTTP 200",
        "error": None,
        "raw_error": None,
    }


def _region_result(service_id):
    return {
        "id": service_id,
        "name": service_id,
        "success": True,
        "unlocked": False,
        "status_code": 200,
        "latency_ms": 12,
        "connection": Checker.CONNECTION_OK,
        "connection_ok": True,
        "http_response_received": True,
        "status_group": "2xx",
        "availability": Checker.AVAILABILITY_REGION_BLOCKED,
        "availability_confirmed": False,
        "expected_status_match": True,
        "region_blocked": True,
        "country": None,
        "country_source": None,
        "bot_challenge": False,
        "auth_challenge": False,
        "explanation": "Ограничено по региону (HTTP 200)",
        "evidence": "Найден маркер геоблока",
        "error": None,
        "raw_error": None,
    }


def _service_entry(service_id):
    return {
        "id": service_id,
        "name": f"Service {service_id}",
        "url": f"https://example.com/{service_id}",
        "method": "GET",
        "expected_statuses": [200],
    }


class _ConcurrencyTracker:
    def __init__(self, delay=0.15):
        self.delay = delay
        self.lock = threading.Lock()
        self.active = 0
        self.peak = 0

    def enter(self):
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)

    def leave(self):
        with self.lock:
            self.active -= 1


class _FakeRunChecker:
    """Подменяет Checker в Api._run_check."""

    def __init__(self, tracker):
        self._tracker = tracker

    def get_ip_info(self):
        return {
            "success": True,
            "ip": "203.0.113.5",
            "city": "Test",
            "region": "Test",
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
        self._tracker.enter()
        try:
            time.sleep(self._tracker.delay)
        finally:
            self._tracker.leave()
        return _available_result(cfg["id"])


class _FirstRunChecker(_FakeRunChecker):
    def __init__(self):
        super().__init__(_ConcurrencyTracker(delay=0))

    def check_service(self, cfg):
        return _available_result(cfg["id"])


class _RetestChecker(Checker):
    """Подменяет main.Checker в Api.retest_service (константы наследуются)."""

    constructed = 0

    def __init__(self, mode=None, proxy_url=None):
        type(self).constructed += 1

    def check_service(self, cfg):
        return _region_result(cfg["id"])

    def close(self):
        pass


class ParallelServiceCheckTests(unittest.TestCase):
    def setUp(self):
        self.checker = Checker(mode="direct", proxy_url=None)

    def tearDown(self):
        self.checker.close()

    def test_checker_check_all_services_runs_in_parallel_and_keeps_order(self):
        services = [_service_entry(f"s{index}") for index in range(4)]
        tracker = _ConcurrencyTracker()

        def fake_check(cfg):
            tracker.enter()
            try:
                time.sleep(tracker.delay)
            finally:
                tracker.leave()
            return {"id": cfg["id"]}

        with patch.object(config, "SERVICES", services):
            with patch.object(self.checker, "check_service", side_effect=fake_check):
                result = self.checker.check_all_services()

        self.assertEqual([item["id"] for item in result], ["s0", "s1", "s2", "s3"])
        self.assertGreaterEqual(tracker.peak, 2, "проверки должны идти параллельно")

    def test_run_check_uses_limited_pool_without_losing_rows(self):
        tracker = _ConcurrencyTracker()
        services = [
            {"id": f"s{index}", "name": f"Service {index}"}
            for index in range(4)
        ]
        api = main.Api()

        with patch.object(main, "validated_services", return_value=services):
            payload = api._run_check(
                _FakeRunChecker(tracker), "direct", "direct", "run-concurrent"
            )

        self.assertEqual(
            [item["id"] for item in payload["results"]],
            ["s0", "s1", "s2", "s3"],
        )
        self.assertGreaterEqual(
            tracker.peak, 2, "Api._run_check должен запускать сервисы параллельно"
        )
        self.assertLessEqual(tracker.peak, main.SERVICE_MAX_WORKERS)


class SingleServiceRetestTests(unittest.TestCase):
    def _run_first(self):
        api = main.Api()
        services = [
            {"id": "one", "name": "One"},
            {"id": "two", "name": "Two"},
        ]
        with patch.object(main, "validated_services", return_value=services):
            api._run_check(
                _FirstRunChecker(), "direct", "direct", "run-first"
            )
        return api

    def test_retest_updates_only_one_row_and_recalculates_summary(self):
        api = self._run_first()
        before = {item["id"]: dict(item) for item in api._last_results}
        _RetestChecker.constructed = 0

        with patch.object(main, "Checker", _RetestChecker):
            with patch.object(main, "validated_services", return_value=[
                {"id": "one", "name": "One"},
                {"id": "two", "name": "Two"},
            ]):
                with patch.object(api, "_emit") as emit:
                    result = api.retest_service(
                        "one", mode="direct", run_token="retest-1"
                    )

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["service"]["id"], "one")
        self.assertEqual(result["service"]["availability"], "region_blocked")
        self.assertFalse(result["service"]["availability_confirmed"])
        self.assertEqual(_RetestChecker.constructed, 1)
        emit.assert_not_called()

        ids = [item["id"] for item in api._last_results]
        self.assertEqual(ids, ["one", "two"])
        two_after = next(item for item in api._last_results if item["id"] == "two")
        self.assertEqual(two_after, before["two"])
        self.assertTrue(two_after["availability_confirmed"])

        summary = result["summary"]
        self.assertEqual(summary["level"], "warning")
        kinds = [item["kind"] for item in summary["warnings"]]
        self.assertIn("services_region", kinds)
        self.assertNotIn("services", kinds)
        self.assertIn("one", summary["detail"].lower())

    def test_unknown_service_is_rejected_without_network(self):
        api = self._run_first()

        with patch.object(
            main, "Checker", side_effect=AssertionError("Checker не должен создаваться")
        ):
            result = api.retest_service("missing", mode="direct")

        self.assertFalse(result["ok"])
        self.assertIn("не найден", result["error"])

    def test_empty_service_id_is_rejected(self):
        api = main.Api()

        with patch.object(
            main, "Checker", side_effect=AssertionError("Checker не должен создаваться")
        ):
            result = api.retest_service("   ", mode="direct")

        self.assertFalse(result["ok"])
        self.assertIn("Не указан сервис", result["error"])

    def test_retest_is_rejected_while_another_check_is_active(self):
        api = main.Api()
        api._active_checker = object()

        with patch.object(
            main, "Checker", side_effect=AssertionError("Checker не должен создаваться")
        ):
            result = api.retest_service("openai", mode="direct")

        self.assertFalse(result["ok"])
        self.assertIn("уже выполняется", result["error"])
        # Блокировка ретеста должна быть снята, даже если проверка занята.
        self.assertTrue(api._retest_lock.acquire(blocking=False))
        api._retest_lock.release()

    def test_route_country_is_not_reused_after_mode_change(self):
        api = self._run_first()
        api._last_target = {
            "mode": "proxy",
            "host": "127.0.0.1",
            "port": 10809,
            "proxy_url": "http://127.0.0.1:10809",
        }

        with patch.object(main, "Checker", _RetestChecker):
            with patch.object(main, "validated_services", return_value=[
                {"id": "one", "name": "One"},
                {"id": "two", "name": "Two"},
            ]):
                result = api.retest_service("one", mode="direct")

        self.assertTrue(result["ok"], result)
        # Режим сменился: страна egress-IP прошлого Proxy-прогона не подходит.
        self.assertIsNone(result["service"]["country"])
        self.assertIsNone(result["service"]["country_source"])

    def test_stale_full_run_does_not_overwrite_newer_snapshot(self):
        api = main.Api()
        api._last_results = [{"id": "old"}]
        api._last_summary = {"level": "ok", "detail": "old snapshot"}
        services = [{"id": "one", "name": "One"}]

        class _BumpGenerationChecker(_FirstRunChecker):
            def check_service(self, cfg):
                # Имитируем ретест/новый прогон, стартовавший во время старого.
                with api._snapshot_lock:
                    api._snapshot_generation += 1
                return _available_result(cfg["id"])

        with patch.object(main, "validated_services", return_value=services):
            payload = api._run_check(
                _BumpGenerationChecker(), "direct", "direct", "run-stale"
            )

        self.assertEqual([item["id"] for item in payload["results"]], ["one"])
        self.assertEqual(api._last_results, [{"id": "old"}])
        self.assertEqual(api._last_summary, {"level": "ok", "detail": "old snapshot"})


if __name__ == "__main__":
    unittest.main()
