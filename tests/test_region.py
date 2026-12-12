"""Unit-тесты региональной проверки: разбор региона/провайдера и сравнение.

Сеть не используется: проверяются только чистые функции на типичных,
неполных и некорректных ответах ipinfo.io.
"""

import unittest

from checker import compare_regions, normalize_region, parse_provider


class NormalizeRegionTests(unittest.TestCase):
    def test_full_payload(self):
        region = normalize_region(
            {
                "ip": "185.220.101.5",
                "country": "de",
                "region": "Hesse",
                "city": "Frankfurt",
                "org": "AS208395 BitLaunch",
                "loc": "50.1,8.6",
            }
        )
        self.assertEqual(region["ip"], "185.220.101.5")
        self.assertEqual(region["country"], "DE")
        self.assertEqual(region["region"], "Hesse")
        self.assertEqual(region["city"], "Frankfurt")
        self.assertEqual(
            region["provider"], {"asn": "AS208395", "name": "BitLaunch"}
        )
        self.assertTrue(region["complete"])
        self.assertEqual(region["missing"], [])

    def test_country_name_is_not_uppercased(self):
        region = normalize_region({"country": "Germany"})
        self.assertEqual(region["country"], "Germany")

    def test_empty_payload_is_reported_as_missing(self):
        for payload in ({}, None, [], "not a mapping", 42):
            with self.subTest(payload=payload):
                region = normalize_region(payload)
                self.assertIsNone(region["ip"])
                self.assertIsNone(region["country"])
                self.assertIsNone(region["region"])
                self.assertIsNone(region["city"])
                self.assertIsNone(region["provider"])
                self.assertFalse(region["complete"])
                self.assertEqual(
                    region["missing"],
                    ["country", "region", "city", "provider"],
                )

    def test_unknown_markers_become_none(self):
        region = normalize_region(
            {
                "ip": "N/A",
                "country": " n/a ",
                "region": "-",
                "city": "—",
                "org": "unknown",
            }
        )
        self.assertIsNone(region["ip"])
        self.assertIsNone(region["country"])
        self.assertIsNone(region["region"])
        self.assertIsNone(region["city"])
        self.assertIsNone(region["provider"])
        self.assertFalse(region["complete"])

    def test_non_string_values_do_not_crash(self):
        region = normalize_region(
            {"ip": True, "country": None, "region": 123, "city": 45.6, "org": []}
        )
        self.assertIsNone(region["ip"])
        self.assertEqual(region["region"], "123")
        self.assertEqual(region["city"], "45.6")
        self.assertIsNone(region["provider"])

    def test_container_and_nan_values_become_none(self):
        region = normalize_region(
            {"city": ["Test"], "region": float("nan"), "country": {"code": "DE"}}
        )
        self.assertIsNone(region["city"])
        self.assertIsNone(region["region"])
        self.assertIsNone(region["country"])

    def test_country_code_na_and_city_none_are_real_values(self):
        # NA — ISO-код Намибии, None — реальный город в Италии.
        region = normalize_region({"country": "NA", "city": "None"})
        self.assertEqual(region["country"], "NA")
        self.assertEqual(region["city"], "None")

    def test_normalization_is_idempotent_for_provider(self):
        first = normalize_region({"country": "DE", "org": "AS1 Test"})
        second = normalize_region(first)
        self.assertEqual(second["provider"], {"asn": "AS1", "name": "Test"})
        self.assertEqual(second["country"], "DE")

    def test_extra_keys_are_ignored(self):
        region = normalize_region(
            {"country": "US", "city": "Ashburn", "unexpected": {"nested": 1}}
        )
        self.assertEqual(region["country"], "US")
        self.assertEqual(region["city"], "Ashburn")


class ParseProviderTests(unittest.TestCase):
    def test_asn_with_name(self):
        self.assertEqual(
            parse_provider("AS15169 Google LLC"),
            {"asn": "AS15169", "name": "Google LLC"},
        )

    def test_asn_case_is_normalized(self):
        self.assertEqual(
            parse_provider("as208395 bitlaunch"),
            {"asn": "AS208395", "name": "bitlaunch"},
        )

    def test_asn_without_name(self):
        self.assertEqual(parse_provider("AS999"), {"asn": "AS999", "name": None})

    def test_name_without_asn(self):
        self.assertEqual(
            parse_provider("Some Provider Ltd"),
            {"asn": None, "name": "Some Provider Ltd"},
        )

    def test_empty_and_unknown_values(self):
        for value in (None, "", "   ", "N/A", "unknown", False, 0):
            with self.subTest(value=value):
                self.assertIsNone(parse_provider(value))


class CompareRegionsTests(unittest.TestCase):
    @staticmethod
    def payload(country, region, city, org="AS1 Provider"):
        return {
            "country": country,
            "region": region,
            "city": city,
            "org": org,
        }

    def test_same_region_matches(self):
        result = compare_regions(
            self.payload("DE", "Hesse", "Frankfurt"),
            self.payload("de", "hesse", "frankfurt"),
        )
        self.assertEqual(result["status"], "match")
        self.assertTrue(result["same_country"])
        self.assertTrue(result["same_region"])
        self.assertTrue(result["same_city"])
        self.assertTrue(result["same_provider"])
        self.assertEqual(result["differences"], [])

    def test_different_country_is_mismatch(self):
        result = compare_regions(
            self.payload("DE", "Hesse", "Frankfurt"),
            self.payload("US", "Virginia", "Ashburn"),
        )
        self.assertEqual(result["status"], "mismatch")
        self.assertFalse(result["same_country"])
        self.assertIn("Страна: DE → US", result["differences"])
        self.assertIn("DE", result["summary"])
        self.assertIn("US", result["summary"])

    def test_same_country_different_city_is_partial(self):
        result = compare_regions(
            self.payload("DE", "Hesse", "Frankfurt"),
            self.payload("DE", "Bavaria", "Munich"),
        )
        self.assertEqual(result["status"], "partial")
        self.assertTrue(result["same_country"])
        self.assertFalse(result["same_city"])
        self.assertIn("Город: Frankfurt → Munich", result["differences"])

    def test_same_country_different_region_is_partial(self):
        result = compare_regions(
            self.payload("US", "Virginia", "Ashburn"),
            self.payload("US", "California", "Ashburn"),
        )
        self.assertEqual(result["status"], "partial")
        self.assertFalse(result["same_region"])

    def test_provider_only_on_one_side_is_unknown(self):
        result = compare_regions(
            self.payload("DE", "Hesse", "Frankfurt", org="AS1 First"),
            {"country": "DE", "region": "Hesse", "city": "Frankfurt"},
        )
        self.assertEqual(result["status"], "match")
        self.assertIsNone(result["same_provider"])
        self.assertNotIn("Провайдер", " ".join(result["differences"]))

    def test_normalized_payloads_can_be_compared(self):
        left = normalize_region(
            self.payload("DE", "Hesse", "Frankfurt", org="AS1 First")
        )
        right = normalize_region(
            self.payload("DE", "Hesse", "Frankfurt", org="AS2 Second")
        )
        result = compare_regions(left, right)
        self.assertEqual(result["status"], "match")
        self.assertTrue(result["left"]["provider"])
        self.assertTrue(result["right"]["provider"])
        self.assertFalse(result["same_provider"])

    def test_provider_difference_is_reported_without_changing_region_match(self):
        result = compare_regions(
            self.payload("DE", "Hesse", "Frankfurt", org="AS1 First"),
            self.payload("DE", "Hesse", "Frankfurt", org="AS2 Second"),
        )
        self.assertEqual(result["status"], "match")
        self.assertFalse(result["same_provider"])
        self.assertIn("Провайдер: AS1 First → AS2 Second", result["differences"])

    def test_missing_country_is_unknown(self):
        result = compare_regions(
            {"city": "Frankfurt", "org": "AS1 Provider"},
            self.payload("DE", "Hesse", "Frankfurt"),
        )
        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["same_country"])
        self.assertEqual(result["differences"], [])

    def test_both_empty_is_unknown(self):
        result = compare_regions({}, {})
        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["same_country"])
        self.assertIsNone(result["same_region"])
        self.assertIsNone(result["same_city"])
        self.assertIsNone(result["same_provider"])

    def test_non_mapping_inputs_do_not_crash(self):
        result = compare_regions(None, "broken")
        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["left"]["country"])
        self.assertIsNone(result["right"]["country"])

    def test_missing_city_does_not_block_country_match(self):
        result = compare_regions(
            self.payload("DE", "Hesse", "Frankfurt"),
            {"country": "DE"},
        )
        self.assertEqual(result["status"], "match")
        self.assertTrue(result["same_country"])
        self.assertIsNone(result["same_city"])
        self.assertIsNone(result["same_region"])


if __name__ == "__main__":
    unittest.main()
