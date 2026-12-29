#!/usr/bin/env python3
"""Single source of truth for NE_Scan version and release channel metadata."""

import re

__version__ = "2.7.0-beta.2026123001"
APP_VERSION = __version__
APP_NAME = "NE_Scan"

VERSION_RE = re.compile(r"^(\d+\.\d+\.\d+)(?:-beta\.(\d{10}))?$")


def normalize_version(version):
    """Strip leading 'v'/'V' and validate strict SemVer or beta-YYYYMMDDNN format."""
    ver = str(version or "").strip()
    if ver.startswith(("v", "V")):
        ver = ver[1:]
    if not VERSION_RE.match(ver):
        raise ValueError(
            f"Invalid version '{version}'. Expected MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-beta.YYYYMMDDNN"
        )
    return ver


def is_beta(version=None):
    """Return True when the given (or current) version is a beta pre-release."""
    ver = __version__ if version is None else str(version).strip().lstrip("vV")
    return "-beta." in ver


def get_channel(version=None):
    """Return 'beta' for beta versions or 'stable' for release versions."""
    return "beta" if is_beta(version) else "stable"


CHANNEL = get_channel(__version__)


def base_version(version=None):
    """Extract numeric MAJOR.MINOR.PATCH string (e.g. '2.7.0') for OS metadata."""
    ver = (__version__ if version is None else str(version)).strip().lstrip("vV")
    match = VERSION_RE.match(ver)
    if match:
        return match.group(1)
    m_num = re.match(r"^(\d+\.\d+\.\d+)", ver)
    return m_num.group(1) if m_num else "0.0.0"


def to_pep440(version=None):
    """Convert SemVer 'X.Y.Z-beta.YYYYMMDDNN' to PEP 440 'X.Y.ZbYYYYMMDDNN'."""
    ver = normalize_version(__version__ if version is None else version)
    core, beta_num = VERSION_RE.match(ver).groups()
    return f"{core}b{beta_num}" if beta_num else core


def display_app_name(version=None):
    """Return 'NE_Scan BETA' for beta builds or 'NE_Scan' for stable builds."""
    return f"{APP_NAME} BETA" if is_beta(version) else APP_NAME


def format_version_banner(version=None):
    """Format 'vX.Y.Z-beta.YYYYMMDDNN [BETA]' or 'vX.Y.Z' for CLI/UI display."""
    ver = (__version__ if version is None else str(version)).strip().lstrip("vV")
    return f"v{ver} [BETA]" if is_beta(ver) else f"v{ver}"
