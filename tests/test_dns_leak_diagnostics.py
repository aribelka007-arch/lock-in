"""Итерация v1.3 / P0.1: разделение подтверждённой DNS-утечки и косвенных признаков.

Проверки не ходят в сеть: DNS-эхо подменяется словарями, а классификация
вызывается напрямую. Используются служебные/условные адреса, а не реальные
резолверы пользователя.
"""

import unittest
from unittest.mock import patch

from checker import Checker
from main import Api


def _probe_ok(resolver, geo=None):
    return {
        "ok": True,
        "resolver": resolver,
        "resolver_geo": geo,
        "latency_ms": 12,
        "error": None,
        "raw_error": None,
    }


def _probe_error(message="Не удалось выполнить DNS-запрос"):
    return {
        "ok": False,
        "resolver": None,
        "resolver_geo": None,
        "latency_ms": 5,
        "error": message,
        "raw_error": "test error",
    }


class DnsLeakClassificationTests(unittest.TestCase):
    def classify(
        self,
        resolver,
        resolver_geo=None,
        system_resolver="192.0.0.10",
        system_geo="Provider B",
        system_available=True,
    ):
        return Checker._classify_dns_leak(
            resolver,
            resolver_geo,
            system_resolver,
            system_geo,
            system_available,
        )

    def test_same_public_resolver_ip_is_confirmed_leak(self):
        result = self.classify(
            "192.0.0.9",
            "Provider A",
            system_resolver="192.0.0.9",
            system_geo="Provider A",
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_LEAK)
        self.assertTrue(result["evidence"]["same_resolver"])
        self.assertIn("совпадают", result["detail"])
        self.assertIn("192.0.0.9", result["detail"])

    def test_different_public_resolvers_different_subnet_is_no_leak(self):
        result = self.classify(
            "192.0.0.9",
            "Provider A",
            system_resolver="192.88.99.1",
            system_geo="Provider B",
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_OK)
        self.assertFalse(result["evidence"]["same_resolver"])
        self.assertFalse(result["evidence"]["same_subnet"])
        self.assertFalse(result["evidence"]["same_provider"])
        self.assertIn("разные подсети", result["detail"])

    def test_different_resolvers_in_same_ipv4_subnet_are_suspect(self):
        result = self.classify(
            "192.0.0.9",
            "Provider A",
            system_resolver="192.0.0.10",
            system_geo="Provider B",
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_SUSPECT)
        self.assertTrue(result["evidence"]["same_subnet"])
        self.assertIn("/24", result["detail"])
        self.assertIn("косвенный", result["detail"])

    def test_same_dns_provider_with_different_resolvers_is_suspect(self):
        result = self.classify(
            "192.0.0.9",
            "Provider A",
            system_resolver="192.88.99.1",
            system_geo=" provider a ",
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_SUSPECT)
        self.assertTrue(result["evidence"]["same_provider"])
        self.assertIn("DNS-провайдер", result["detail"])
        self.assertIn("косвенный", result["detail"])

    def test_private_resolver_is_suspect_not_confirmed_leak(self):
        result = self.classify(
            "192.168.1.1",
            None,
            system_resolver="192.168.1.1",
            system_geo=None,
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_SUSPECT)
        # Совпадение зафиксировано как факт, но приватный резолвер — только
        # косвенный признак, а не подтверждённая утечка.
        self.assertTrue(result["evidence"]["same_resolver"])
        self.assertIn("локальный или приватный", result["detail"])

    def test_private_resolver_with_other_system_resolver_is_suspect(self):
        result = self.classify(
            "10.0.0.1",
            None,
            system_resolver="192.0.0.10",
            system_geo=None,
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_SUSPECT)
        self.assertIn("приватный", result["detail"])

    def test_same_ipv6_subnet_uses_64_prefix_and_is_suspect(self):
        result = self.classify(
            "2001:1::1",
            "Provider A",
            system_resolver="2001:1::2",
            system_geo="Provider B",
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_SUSPECT)
        self.assertTrue(result["evidence"]["same_subnet"])
        self.assertIn("/64", result["detail"])

    def test_ipv6_addresses_in_same_broad_prefix_do_not_false_positive(self):
        # Раньше IPv6 сравнивался по /24: такие адреса попадали в «одну сеть»
        # и давали ложный признак утечки. Теперь сравнение идёт по /64.
        result = self.classify(
            "2001:3::1",
            "Provider A",
            system_resolver="2001:1::1",
            system_geo="Provider B",
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_OK)
        self.assertFalse(result["evidence"]["same_subnet"])
        self.assertIn("разные подсети", result["detail"])

    def test_unavailable_system_dns_marks_check_incomplete_but_not_leak(self):
        result = self.classify(
            "192.0.0.9",
            "Provider A",
            system_resolver=None,
            system_geo=None,
            system_available=False,
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_OK)
        self.assertFalse(result["evidence"]["system_probe_available"])
        self.assertFalse(result["evidence"]["comparison_performed"])
        self.assertIn("недоступен", result["detail"])
        self.assertIn("неполная", result["detail"])

    def test_private_resolver_with_unavailable_system_dns_is_still_suspect(self):
        result = self.classify(
            "192.168.1.1",
            None,
            system_resolver=None,
            system_geo=None,
            system_available=False,
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_SUSPECT)
        self.assertIn("приватный", result["detail"])
        self.assertIn("недоступен", result["detail"])

    def test_successful_system_probe_with_non_ip_resolver_is_incomplete(self):
        result = self.classify(
            "192.0.0.9",
            "Provider A",
            system_resolver="dns.example.com",
            system_geo="Provider B",
            system_available=True,
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_OK)
        self.assertTrue(result["evidence"]["system_probe_available"])
        self.assertFalse(result["evidence"]["comparison_performed"])
        self.assertIn("не распознан", result["detail"])

    def test_ipv4_mapped_ipv6_resolver_matches_plain_ipv4(self):
        result = self.classify(
            "::ffff:192.0.0.9",
            "Provider A",
            system_resolver="192.0.0.9",
            system_geo="Provider A",
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_LEAK)
        self.assertTrue(result["evidence"]["same_resolver"])

    def test_unparseable_proxy_resolver_does_not_claim_leak(self):
        result = self.classify(
            "not-an-ip",
            None,
            system_resolver="192.0.0.10",
            system_geo="Provider B",
        )

        self.assertEqual(result["status"], Checker.DNS_STATUS_OK)
        self.assertIn("не распознан", result["detail"])

    def test_evidence_contains_comparison_basis(self):
        result = self.classify(
            "192.0.0.9",
            "Provider A",
            system_resolver="192.0.0.10",
            system_geo="Provider B",
        )

        self.assertEqual(result["evidence"]["proxy_resolver"], "192.0.0.9")
        self.assertEqual(result["evidence"]["system_resolver"], "192.0.0.10")
        self.assertEqual(result["evidence"]["proxy_resolver_geo"], "Provider A")
        self.assertEqual(result["evidence"]["system_resolver_geo"], "Provider B")
        self.assertTrue(result["evidence"]["system_probe_available"])
        self.assertTrue(result["evidence"]["comparison_performed"])


class DnsCheckIntegrationTests(unittest.TestCase):
    def tearDown(self):
        checker = getattr(self, "checker", None)
        if checker is not None:
            checker.close()

    def test_proxy_check_returns_confirmed_leak_for_matching_resolvers(self):
        self.checker = Checker(mode="proxy", proxy_url="http://127.0.0.1:10809")

        with patch.object(
            self.checker,
            "_dns_probe",
            side_effect=[
                _probe_ok("192.0.0.9", "Provider A"),
                _probe_ok("192.0.0.9", "Provider A"),
            ],
        ):
            result = self.checker._run_dns_check()

        self.assertTrue(result["success"], result)
        self.assertEqual(result["status"], Checker.DNS_STATUS_LEAK)
        self.assertEqual(result["resolver"], "192.0.0.9")
        self.assertEqual(result["system_resolver"], "192.0.0.9")
        self.assertTrue(result["evidence"]["same_resolver"])

    def test_proxy_check_returns_suspect_for_same_subnet(self):
        self.checker = Checker(mode="proxy", proxy_url="http://127.0.0.1:10809")

        with patch.object(
            self.checker,
            "_dns_probe",
            side_effect=[
                _probe_ok("192.0.0.9", "Provider A"),
                _probe_ok("192.0.0.10", "Provider B"),
            ],
        ):
            result = self.checker._run_dns_check()

        self.assertTrue(result["success"], result)
        self.assertEqual(result["status"], Checker.DNS_STATUS_SUSPECT)
        self.assertTrue(result["evidence"]["same_subnet"])

    def test_proxy_check_with_unavailable_system_dns_is_incomplete(self):
        self.checker = Checker(mode="proxy", proxy_url="http://127.0.0.1:10809")

        with patch.object(
            self.checker,
            "_dns_probe",
            side_effect=[
                _probe_ok("192.0.0.9", "Provider A"),
                _probe_error("Системный DNS недоступен"),
            ],
        ):
            result = self.checker._run_dns_check()

        self.assertTrue(result["success"], result)
        self.assertEqual(result["status"], Checker.DNS_STATUS_OK)
        self.assertIsNone(result["system_resolver"])
        self.assertFalse(result["evidence"]["system_probe_available"])
        self.assertIn("неполная", result["detail"])

    def test_probe_error_returns_dns_error_status(self):
        self.checker = Checker(mode="proxy", proxy_url="http://127.0.0.1:10809")

        with patch.object(
            self.checker,
            "_dns_probe",
            return_value=_probe_error("DNS-сервис вернул некорректный ответ"),
        ):
            result = self.checker._run_dns_check()

        self.assertFalse(result["success"], result)
        self.assertEqual(result["status"], Checker.DNS_STATUS_ERROR)
        self.assertIn("некорректный ответ", result["detail"])
        self.assertFalse(result["evidence"]["system_probe_available"])
        self.assertFalse(result["evidence"]["comparison_performed"])
        self.assertTrue(
            all(value is None or value is False for value in result["evidence"].values())
        )

    def test_direct_mode_does_not_compare_with_proxy(self):
        self.checker = Checker(mode="direct", proxy_url=None)

        with patch.object(
            self.checker,
            "_dns_probe",
            return_value=_probe_ok("192.0.0.9", "Provider A"),
        ) as probe:
            result = self.checker._run_dns_check()

        self.assertTrue(result["success"], result)
        self.assertEqual(result["status"], Checker.DNS_STATUS_OK)
        self.assertEqual(result["mode"], "direct")
        self.assertEqual(result["system_resolver"], "192.0.0.9")
        self.assertFalse(result["evidence"]["comparison_performed"])
        probe.assert_called_once_with(None)


class DnsSummaryTests(unittest.TestCase):
    @staticmethod
    def _summary(status, detail):
        return Api._build_summary(
            {"success": True},
            {"success": True, "status": status, "detail": detail},
            [],
        )

    def test_confirmed_leak_is_shown_in_summary_warnings(self):
        summary = self._summary(Checker.DNS_STATUS_LEAK, "совпали резолверы")

        self.assertEqual(summary["level"], "warning")
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["warnings"][0]["kind"], "dns")
        self.assertIn("совпали резолверы", summary["warnings"][0]["text"])

    def test_suspect_signal_is_shown_in_summary_warnings(self):
        summary = self._summary(Checker.DNS_STATUS_SUSPECT, "общая подсеть")

        self.assertEqual(summary["level"], "warning")
        self.assertEqual(summary["warnings"][0]["kind"], "dns")
        self.assertIn("общая подсеть", summary["warnings"][0]["text"])

    def test_no_leak_signs_add_no_dns_warning(self):
        summary = self._summary(Checker.DNS_STATUS_OK, "резолверы различаются")

        self.assertEqual(summary["level"], "ok")
        self.assertEqual(summary["warnings"], [])


if __name__ == "__main__":
    unittest.main()
