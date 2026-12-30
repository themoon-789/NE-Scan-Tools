"""Unit tests for ne_tls.py (100% AST coverage, strict TLS verification)."""

import os
import ssl
import sys
import types
import unittest
from unittest import mock

from tests.helpers import ensure_repo_on_path, temp_cwd

ensure_repo_on_path()

import ne_tls  # noqa: E402


class TestNeTls(unittest.TestCase):
    def test_resolve_ca_bundle_precedence_and_fallbacks(self):
        with temp_cwd() as tmp:
            ne_ca = tmp / "ne_scan_ca.pem"
            ne_ca.write_text("NE CA PEM", encoding="utf-8")
            env_ca = tmp / "env_ca.pem"
            env_ca.write_text("DUMMY PEM", encoding="utf-8")
            req_ca = tmp / "req_ca.pem"
            req_ca.write_text("DUMMY PEM 2", encoding="utf-8")
            macos_default_ca = tmp / "macos_default.pem"
            macos_default_ca.write_text("MACOS DEFAULT PEM", encoding="utf-8")
            certifi_ca = tmp / "certifi.pem"
            certifi_ca.write_text("CERTIFI PEM", encoding="utf-8")
            default_ca = tmp / "default.pem"
            default_ca.write_text("DEFAULT PEM", encoding="utf-8")
            os_ca = tmp / "os_ca.pem"
            os_ca.write_text("OS PEM", encoding="utf-8")

            # 1. NE_SCAN_CA_FILE takes highest precedence
            with mock.patch.dict(
                os.environ,
                {
                    "NE_SCAN_CA_FILE": str(ne_ca),
                    "REQUESTS_CA_BUNDLE": str(req_ca),
                    "SSL_CERT_FILE": str(env_ca),
                },
            ):
                self.assertEqual(ne_tls.resolve_ca_bundle(), str(ne_ca))

            # 2. REQUESTS_CA_BUNDLE used when NE_SCAN_CA_FILE unset
            with mock.patch.dict(
                os.environ,
                {
                    "NE_SCAN_CA_FILE": str(tmp / "missing_ne.pem"),
                    "REQUESTS_CA_BUNDLE": str(req_ca),
                    "SSL_CERT_FILE": str(env_ca),
                },
            ):
                self.assertEqual(ne_tls.resolve_ca_bundle(), str(req_ca))

            # 3. Custom SSL_CERT_FILE takes priority over certifi
            fake_certifi = types.SimpleNamespace(where=lambda: str(certifi_ca))
            with mock.patch.dict(
                os.environ,
                {"SSL_CERT_FILE": str(env_ca)},
                clear=False,
            ), mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                os.environ.pop("NE_SCAN_CA_FILE", None)
                os.environ.pop("REQUESTS_CA_BUNDLE", None)
                self.assertEqual(ne_tls.resolve_ca_bundle(), str(env_ca))

            # 4. SSL_CERT_FILE=/etc/ssl/cert.pem prefers certifi when installed
            with mock.patch.object(ne_tls, "_MACOS_DEFAULT_CA", str(macos_default_ca)), \
                 mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(macos_default_ca)}, clear=False), \
                 mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                os.environ.pop("NE_SCAN_CA_FILE", None)
                os.environ.pop("REQUESTS_CA_BUNDLE", None)
                self.assertEqual(ne_tls.resolve_ca_bundle(), str(certifi_ca))

            # 5. SSL_CERT_FILE=/etc/ssl/cert.pem falls back to itself when certifi is unavailable
            with mock.patch.object(ne_tls, "_MACOS_DEFAULT_CA", str(macos_default_ca)), \
                 mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(macos_default_ca)}, clear=False), \
                 mock.patch.dict(sys.modules, {"certifi": None}):
                os.environ.pop("NE_SCAN_CA_FILE", None)
                os.environ.pop("REQUESTS_CA_BUNDLE", None)
                self.assertEqual(ne_tls.resolve_ca_bundle(), str(macos_default_ca))

            # 6. certifi.where() used when env vars are unset
            with mock.patch.dict(os.environ, {}, clear=False), \
                 mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                os.environ.pop("NE_SCAN_CA_FILE", None)
                os.environ.pop("SSL_CERT_FILE", None)
                os.environ.pop("REQUESTS_CA_BUNDLE", None)
                self.assertEqual(ne_tls.resolve_ca_bundle(), str(certifi_ca))

            # 7. certifi absent (ImportError) -> ssl.get_default_verify_paths().cafile
            fake_paths = types.SimpleNamespace(cafile=str(default_ca))
            with mock.patch.dict(os.environ, {}, clear=False), \
                 mock.patch.dict(sys.modules, {"certifi": None}), \
                 mock.patch("ne_tls.ssl.get_default_verify_paths", return_value=fake_paths):
                os.environ.pop("NE_SCAN_CA_FILE", None)
                os.environ.pop("SSL_CERT_FILE", None)
                os.environ.pop("REQUESTS_CA_BUNDLE", None)
                self.assertEqual(ne_tls.resolve_ca_bundle(), str(default_ca))

            # 8. standard OS CA paths fallback
            missing_paths = types.SimpleNamespace(cafile=str(tmp / "no_default.pem"))
            with mock.patch.dict(os.environ, {}, clear=False), \
                 mock.patch.dict(sys.modules, {"certifi": None}), \
                 mock.patch("ne_tls.ssl.get_default_verify_paths", return_value=missing_paths), \
                 mock.patch.object(ne_tls, "STANDARD_CA_PATHS", (str(tmp / "none.pem"), str(os_ca))):
                os.environ.pop("NE_SCAN_CA_FILE", None)
                os.environ.pop("SSL_CERT_FILE", None)
                os.environ.pop("REQUESTS_CA_BUNDLE", None)
                self.assertEqual(ne_tls.resolve_ca_bundle(), str(os_ca))

            # 9. None returned when no bundle found anywhere
            with mock.patch.dict(os.environ, {}, clear=False), \
                 mock.patch.dict(sys.modules, {"certifi": None}), \
                 mock.patch("ne_tls.ssl.get_default_verify_paths", return_value=missing_paths), \
                 mock.patch.object(ne_tls, "STANDARD_CA_PATHS", (str(tmp / "none.pem"),)):
                os.environ.pop("NE_SCAN_CA_FILE", None)
                os.environ.pop("SSL_CERT_FILE", None)
                os.environ.pop("REQUESTS_CA_BUNDLE", None)
                self.assertIsNone(ne_tls.resolve_ca_bundle())

    def test_create_ssl_context_strict_and_configure_env(self):
        fake_ctx = mock.MagicMock(spec=ssl.SSLContext)
        with mock.patch("ne_tls.resolve_ca_bundle", return_value="/tmp/fake_ca.pem"), \
             mock.patch("ne_tls.ssl.create_default_context", return_value=fake_ctx) as m_cdc:
            ctx = ne_tls.create_ssl_context()
            self.assertIs(ctx, fake_ctx)
            m_cdc.assert_called_once_with(cafile="/tmp/fake_ca.pem")
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

        # Real SSLContext check with bundled certifi (when available)
        real_ctx = ne_tls.create_ssl_context()
        self.assertEqual(real_ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(real_ctx.check_hostname)
        self.assertEqual(real_ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

        # Explicit cafile overrides resolve_ca_bundle
        with mock.patch("ne_tls.resolve_ca_bundle", side_effect=AssertionError("should not be called")), \
             mock.patch("ne_tls.ssl.create_default_context", return_value=fake_ctx) as m_cdc2:
            ne_tls.create_ssl_context(cafile="/custom/ca.pem")
            m_cdc2.assert_called_once_with(cafile="/custom/ca.pem")

        # configure_process_ssl_env sets SSL_CERT_FILE if unset, upgrades /etc/ssl/cert.pem, preserves custom
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SSL_CERT_FILE", None)
            with mock.patch("ne_tls.resolve_ca_bundle", return_value="/tmp/resolved.pem"):
                self.assertEqual(ne_tls.configure_process_ssl_env(), "/tmp/resolved.pem")
                self.assertEqual(os.environ.get("SSL_CERT_FILE"), "/tmp/resolved.pem")
            # Custom SSL_CERT_FILE is preserved
            with mock.patch("ne_tls.resolve_ca_bundle", return_value="/tmp/other.pem"):
                ne_tls.configure_process_ssl_env()
                self.assertEqual(os.environ.get("SSL_CERT_FILE"), "/tmp/resolved.pem")
            # macOS default /etc/ssl/cert.pem is upgraded to resolved certifi bundle
            os.environ["SSL_CERT_FILE"] = ne_tls._MACOS_DEFAULT_CA
            with mock.patch("ne_tls.resolve_ca_bundle", return_value="/tmp/certifi.pem"):
                self.assertEqual(ne_tls.configure_process_ssl_env(), "/tmp/certifi.pem")
                self.assertEqual(os.environ.get("SSL_CERT_FILE"), "/tmp/certifi.pem")

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SSL_CERT_FILE", None)
            with mock.patch("ne_tls.resolve_ca_bundle", return_value=None):
                self.assertIsNone(ne_tls.configure_process_ssl_env())
                self.assertNotIn("SSL_CERT_FILE", os.environ)


if __name__ == "__main__":
    unittest.main()
