#!/usr/bin/env python3
"""
NE_Scan — Strict TLS / CA Bundle Resolution Helpers
=====================================================
แก้ปัญหา SSL: CERTIFICATE_VERIFY_FAILED ใน PyInstaller standalone builds
(macOS / Windows / Linux) โดยยังคงบังคับใช้ TLS verification เสมอ:
  - verify_mode = ssl.CERT_REQUIRED
  - check_hostname = True
  - minimum_version = ssl.TLSVersion.TLSv1_2

Zero-dep CLI safe: `certifi` ถูก import แบบ lazy ภายในฟังก์ชันเท่านั้น
"""

from __future__ import annotations

import os
import ssl

_MACOS_DEFAULT_CA = "/etc/ssl/cert.pem"

STANDARD_CA_PATHS: tuple[str, ...] = (
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
)


def resolve_ca_bundle() -> str | None:
    """ค้นหา CA bundle PEM ที่ใช้งานได้ (NE_SCAN_CA_FILE -> REQUESTS_CA_BUNDLE -> custom SSL_CERT_FILE -> certifi -> OpenSSL/OS PEM)"""
    for env_key in ("NE_SCAN_CA_FILE", "REQUESTS_CA_BUNDLE"):
        candidate = os.environ.get(env_key, "").strip()
        if candidate and os.path.isfile(candidate):
            return candidate

    ssl_cert_file = os.environ.get("SSL_CERT_FILE", "").strip()
    if (
        ssl_cert_file
        and os.path.isfile(ssl_cert_file)
        and os.path.normpath(ssl_cert_file) != os.path.normpath(_MACOS_DEFAULT_CA)
    ):
        return ssl_cert_file

    try:
        import certifi

        certifi_ca = certifi.where()
        if certifi_ca and os.path.isfile(certifi_ca):
            return certifi_ca
    except ImportError:
        pass

    if ssl_cert_file and os.path.isfile(ssl_cert_file):
        return ssl_cert_file

    default_ca = ssl.get_default_verify_paths().cafile
    if default_ca and os.path.isfile(default_ca):
        return default_ca

    for candidate in STANDARD_CA_PATHS:
        if os.path.isfile(candidate):
            return candidate

    return None


def create_ssl_context(cafile: str | None = None) -> ssl.SSLContext:
    """สร้าง ssl.SSLContext ที่บังคับตรวจสอบ Certificate และ Hostname อย่างเข้มงวด"""
    bundle = cafile if cafile is not None else resolve_ca_bundle()
    ctx = ssl.create_default_context(cafile=bundle)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def configure_process_ssl_env() -> str | None:
    """ตั้งค่า SSL_CERT_FILE ให้ process หากยังไม่ถูกกำหนดหรือเป็นค่า default ของ macOS"""
    bundle = resolve_ca_bundle()
    current = os.environ.get("SSL_CERT_FILE", "").strip()
    if bundle and (not current or os.path.normpath(current) == os.path.normpath(_MACOS_DEFAULT_CA)):
        os.environ["SSL_CERT_FILE"] = bundle
    return bundle
