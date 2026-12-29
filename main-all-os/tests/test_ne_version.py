"""Mocked unit tests for ne_version.py (100% function coverage)."""

import unittest

import ne_version


class TestNeVersion(unittest.TestCase):
    def test_version_helpers_and_formatting(self):
        self.assertEqual(ne_version.normalize_version("v2.7.0"), "2.7.0")
        self.assertEqual(
            ne_version.normalize_version("V2.7.0-beta.2026123001"),
            "2.7.0-beta.2026123001",
        )
        for bad in ("", "2.7", "v2.7.0-beta.1", "2.7.0-rc.1", "bad"):
            with self.assertRaises(ValueError):
                ne_version.normalize_version(bad)

        self.assertFalse(ne_version.is_beta("2.6.0"))
        self.assertTrue(ne_version.is_beta("v2.7.0-beta.2026123001"))
        self.assertEqual(ne_version.get_channel("2.6.0"), "stable")
        self.assertEqual(ne_version.get_channel("2.7.0-beta.2026123001"), "beta")

        self.assertEqual(ne_version.base_version("2.7.0-beta.2026123001"), "2.7.0")
        self.assertEqual(ne_version.base_version("1.2.3-custom"), "1.2.3")
        self.assertEqual(ne_version.base_version("invalid"), "0.0.0")

        self.assertEqual(ne_version.to_pep440("2.7.0"), "2.7.0")
        self.assertEqual(ne_version.to_pep440("v2.7.0-beta.2026123001"), "2.7.0b2026123001")

        self.assertEqual(ne_version.display_app_name("2.6.0"), "NE_Scan")
        self.assertEqual(ne_version.display_app_name("2.7.0-beta.2026123001"), "NE_Scan BETA")

        self.assertEqual(ne_version.format_version_banner("2.6.0"), "v2.6.0")
        self.assertEqual(
            ne_version.format_version_banner("v2.7.0-beta.2026123001"),
            "v2.7.0-beta.2026123001 [BETA]",
        )


if __name__ == "__main__":
    unittest.main()
