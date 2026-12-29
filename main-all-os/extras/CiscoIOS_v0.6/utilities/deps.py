# utilities/deps.py
# -*- coding: utf-8 -*-
"""Optional/lazy third-party dependency helpers for CiscoIOS_v0.6."""

import importlib
import importlib.util
import sys

OPTIONAL_PACKAGES = ("paramiko", "rich", "pytimedinput", "questionary", "ping3")
REQUIREMENTS_PATH = "extras/CiscoIOS_v0.6/requirements.txt"


class MissingDependencyError(ImportError):
    """Raised when an optional third-party dependency is required but missing."""


def check_missing_dependencies(packages=OPTIONAL_PACKAGES):
    """Return a list of missing optional third-party package names."""
    missing = []
    for pkg in packages:
        try:
            spec = importlib.util.find_spec(pkg)
        except (ValueError, ModuleNotFoundError):
            spec = sys.modules.get(pkg)
        if spec is None:
            missing.append(pkg)
    return missing


def format_missing_dependencies_message(missing):
    """Return a clear installation message naming missing packages."""
    if not missing:
        return ""
    pkg_list = ", ".join(missing)
    return (
        f"Missing optional dependencies for CiscoIOS_v0.6: {pkg_list}\n"
        f"Please install them with:\n"
        f"  pip install -r {REQUIREMENTS_PATH}"
    )


def require_dependency(package_name):
    """Import and return package_name, or raise MissingDependencyError."""
    top_pkg = package_name.split(".")[0]
    try:
        module = importlib.import_module(package_name)
    except ImportError as exc:
        raise MissingDependencyError(
            format_missing_dependencies_message([top_pkg])
        ) from exc
    if module is None:
        raise MissingDependencyError(
            format_missing_dependencies_message([top_pkg])
        )
    return module


def get_console(record=False):
    """Return a real rich.console.Console instance or raise MissingDependencyError."""
    rich_console = require_dependency("rich.console")
    return rich_console.Console(record=record)


class LazyConsole:
    """Defer rich.console.Console creation until first attribute access or unwrap."""

    def __init__(self, *args, **kwargs):
        self._args = args
        self._kwargs = kwargs
        self._instance = None

    def unwrap(self):
        if self._instance is None:
            rich_console = require_dependency("rich.console")
            self._instance = rich_console.Console(*self._args, **self._kwargs)
        return self._instance

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(self.unwrap(), name)


def resolve_symbol(symbol, package_name, attr_name=None):
    """Return symbol if available/mocked, otherwise import package_name lazily."""
    if symbol is not None:
        return symbol
    module = require_dependency(package_name)
    if attr_name is None:
        return module
    return getattr(module, attr_name)


def unwrap_console(console_obj):
    """Unwrap LazyConsole to a real Console while passing through mocks."""
    if isinstance(console_obj, LazyConsole):
        return console_obj.unwrap()
    return console_obj
