# tests/cisco_test_helpers.py
# -*- coding: utf-8 -*-
"""Shared mocks, fakes, and isolation helpers for CiscoIOS_v0.6 tests."""

from contextlib import ExitStack, contextmanager
import importlib
import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
CISCO_DIR = os.path.join(REPO_ROOT, "extras", "CiscoIOS_v0.6")

_ORIG_SLEEP = time.sleep


def ensure_root_first():
    """Keep REPO_ROOT ahead of CISCO_DIR on sys.path so root `main` always wins."""
    if CISCO_DIR not in sys.path:
        sys.path.append(CISCO_DIR)
    while REPO_ROOT in sys.path:
        sys.path.remove(REPO_ROOT)
    sys.path.insert(0, REPO_ROOT)


def ensure_cisco_path():
    """Ensure extras/CiscoIOS_v0.6 is on sys.path without colliding with root main."""
    ensure_root_first()
    if "main" not in sys.modules:
        import main as _root_main  # noqa: F401


def load_cisco_main():
    """Load extras/CiscoIOS_v0.6/main.py under alias 'cisco_ios_main'."""
    ensure_cisco_path()
    mod_name = "cisco_ios_main"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    main_path = os.path.join(CISCO_DIR, "main.py")
    spec = importlib.util.spec_from_file_location(mod_name, main_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    ensure_root_first()
    return module


def make_device_entry(
    hostname="",
    target_version="",
    mode="",
    status=True,
    vty="ssh",
    error="",
    pid="",
    serial="",
    storage_name="",
    stack_switch=False,
    switch_number=None,
    on_progress=True,
    last_execution="",
    baseline_before=False,
    baseline_after=False,
    installed="",
    activated="",
    confirmed=False,
):
    """Build a device dictionary matching Common.get_device_ip() schema."""
    return {
        "hostname": hostname,
        "target_version": target_version,
        "mode": mode,
        "status": status,
        "vty": vty,
        "error": error,
        "pid": pid,
        "serial": serial,
        "storage_name": storage_name,
        "properties": {
            "stack_switch": stack_switch,
            "switch_number": dict(switch_number) if switch_number else {},
            "interfaces": {},
            "vlans": {},
        },
        "progress": {
            "on_progress": on_progress,
            "last_execution": last_execution,
            "baseline_before": baseline_before,
            "baseline_after": baseline_after,
            "software": {
                "remove": "",
                "installed": installed,
                "activated": activated,
                "confirmed": confirmed,
            },
        },
    }


class FakeText:
    """Lightweight stub for rich.text.Text."""

    def __init__(self, text="", style="", justify=None):
        self.parts = [(str(text), style)] if text != "" else []
        self.style = style
        self.justify = justify

    def append(self, text, style=""):
        if isinstance(text, FakeText):
            self.parts.extend(text.parts)
        else:
            self.parts.append((str(text), style))
        return self

    def __str__(self):
        return "".join(part for part, _ in self.parts)

    def __repr__(self):
        return f"FakeText({str(self)!r})"


class FakeTable:
    """Lightweight stub for rich.table.Table."""

    def __init__(self, *args, **kwargs):
        self.kwargs = kwargs
        self.columns = []
        self.rows = []

    def add_column(self, header="", **kwargs):
        self.columns.append((header, kwargs))

    def add_row(self, *cells):
        self.rows.append(cells)

    def __str__(self):
        lines = [" | ".join(col[0] for col in self.columns)]
        for row in self.rows:
            lines.append(" | ".join(str(cell) for cell in row))
        return "\n".join(lines)


class FakeConsole:
    """Lightweight stub for rich.console.Console."""

    def __init__(self, *args, file=None, record=False, **kwargs):
        self.file = file
        self.record = record
        self.printed = []

    def print(self, *objects, end="\n", **kwargs):
        rendered = " ".join(str(obj) for obj in objects)
        self.printed.append(rendered)
        if self.file is not None:
            self.file.write(rendered + end)

    def export_text(self):
        text = "\n".join(self.printed)
        self.printed.clear()
        return text


class FakeLive:
    """Lightweight context manager stub for rich.live.Live."""

    def __init__(self, renderable=None, **kwargs):
        self.renderable = renderable
        self.updates = []
        self.kwargs = kwargs

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False

    def update(self, renderable):
        self.renderable = renderable
        self.updates.append(renderable)


class FakeGroup:
    """Lightweight stub for rich.console.Group."""

    def __init__(self, *renderables):
        self.renderables = renderables


class FakePanel:
    """Lightweight stub for rich.panel.Panel."""

    def __init__(self, renderable, **kwargs):
        self.renderable = renderable
        self.kwargs = kwargs


class FakeBox:
    """Lightweight stub for rich.box."""

    SQUARE = "SQUARE"


class FakeQuestionaryChoice:
    """Stub for questionary.Choice."""

    def __init__(self, title, shortcut_key=None, **kwargs):
        self.title = title
        self.shortcut_key = shortcut_key


class FakeQuestionarySelect:
    """Stub for questionary.select(...)."""

    def __init__(self, answer):
        self._answer = answer

    def ask(self):
        return self._answer


class FakeQuestionary:
    """Stub for questionary module."""

    Choice = FakeQuestionaryChoice

    def __init__(self, answers):
        self._answers = list(answers)
        self.prompts = []

    def select(self, message, choices=None, **kwargs):
        self.prompts.append((message, choices))
        answer = self._answers.pop(0) if self._answers else "Exit"
        return FakeQuestionarySelect(answer)


class FakeTransport:
    """Stub for paramiko Transport."""

    def __init__(self, active=True):
        self._active = active

    def is_active(self):
        return self._active


class FakeSSHChannel:
    """Stub for paramiko invoke_shell channel."""

    def __init__(self, recv_chunks=None, active=True):
        self._chunks = list(recv_chunks or [b"Router#"])
        self._transport = FakeTransport(active=active)
        self.sent = []
        self.timeout = 60
        self.closed = False

    def settimeout(self, timeout):
        self.timeout = timeout

    def recv(self, size):
        if self._chunks:
            chunk = self._chunks.pop(0)
            if isinstance(chunk, BaseException):
                raise chunk
            return chunk if isinstance(chunk, bytes) else chunk.encode("utf-8")
        return b"Router#"

    def send(self, data):
        self.sent.append(data)

    def get_transport(self):
        return self._transport

    def close(self):
        self.closed = True


class FakeSSHClient:
    """Stub for paramiko.SSHClient."""

    def __init__(self, channel=None, connect_side_effect=None):
        self.channel = channel or FakeSSHChannel()
        self.connect_side_effect = connect_side_effect
        self.connect_calls = []
        self.policies = []

    def set_missing_host_key_policy(self, policy):
        self.policies.append(policy)

    def connect(self, *args, **kwargs):
        self.connect_calls.append((args, kwargs))
        if self.connect_side_effect is not None:
            if callable(self.connect_side_effect):
                res = self.connect_side_effect(*args, **kwargs)
                if isinstance(res, BaseException):
                    raise res
            else:
                raise self.connect_side_effect

    def invoke_shell(self):
        return self.channel


def fast_sleep(secs):
    """Yield briefly for thread-startup 0.3s/0.1s waits; skip long sleeps."""
    if secs == 0.3:
        _ORIG_SLEEP(0.015)
    elif secs == 0.1:
        _ORIG_SLEEP(0.002)


@contextmanager
def temporary_cisco_workspace():
    """Create an isolated temp directory with CiscoIOS_v0.6 config/info/resource fixtures."""
    with tempfile.TemporaryDirectory() as tmpdir:
        for sub in ("config", "information", "resources", "baseline", "session-logs"):
            os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)

        with open(os.path.join(tmpdir, "config", "configSSH.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {"ssh_port": 22, "look_for_keys": False, "allow_agent": False, "timeout": 10},
                fh,
            )
        with open(os.path.join(tmpdir, "config", "configSessions.json"), "w", encoding="utf-8") as fh:
            json.dump({"sessions": "5"}, fh)
        with open(os.path.join(tmpdir, "config", "remoteServer.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "ServerUser": "ftpuser",
                    "ServerPass": "ftppass",
                    "ServerIP": "10.0.0.50",
                    "ServerPort": "21",
                },
                fh,
            )
        with open(os.path.join(tmpdir, "config", "resultPATH.json"), "w", encoding="utf-8") as fh:
            json.dump({"Baseline": "baseline", "Session-Logs": "session-logs"}, fh)
        with open(os.path.join(tmpdir, "information", "credential.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "credential": {"Username": "admin", "Password": "secret"},
                    "enable": "enablepass",
                },
                fh,
            )
        with open(os.path.join(tmpdir, "information", "images.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "2960L": {
                        "imageName": "c2960l-universalk9-mz.152-7.E12.bin",
                        "type": "IOS",
                        "release": "15.2.7E12",
                        "imageSize": "16267264",
                        "MD5": "c7c7a26a076f1c07ebc8e08678c9b079",
                    },
                    "9200": {
                        "imageName": "cat9k_lite_iosxe.17.12.05.SPA.bin",
                        "type": "IOS-XE",
                        "release": "17.12.5",
                        "imageSize": "470819491",
                        "MD5": "85a45e5e54a4fd2b5b34b07edd96a4c6",
                    },
                },
                fh,
            )
        with open(os.path.join(tmpdir, "information", "headers.txt"), "w", encoding="utf-8") as fh:
            fh.write(
                "[title]\nCisco IOS Toolkit\n[end]\n"
                "[info]\nAbout Info\n[end]\n"
                "[menu]\nHelp Menu\n[end]\n"
                "[devices]\nDevices Header\n[end]\n"
                "[configuration]\nConfig Header\n[end]\n"
                "[software]\nSoftware Header\n[end]\n"
                "[tool]\nFile Tool Header\n[end]\n"
                "[monitor]\nMonitor Header\n[end]\n"
                "[support]\nSupport Header\n[end]\n"
                "[setting]\nSetting Header\n[end]\n"
            )
        with open(os.path.join(tmpdir, "resources", "devices_ip.txt"), "w", encoding="utf-8") as fh:
            fh.write("# comment\n192.168.1.1\n192.168.1.2\n")
        with open(os.path.join(tmpdir, "resources", "baseline_commands.txt"), "w", encoding="utf-8") as fh:
            fh.write("! comment\nshow version\nshow ip route\n")
        with open(os.path.join(tmpdir, "resources", "deploy_commands.txt"), "w", encoding="utf-8") as fh:
            fh.write("! deploy\nconfigure terminal\nhostname SW1\nend\n")

        yield tmpdir


def reset_cisco_state():
    """Reset utilities.tools.shared_instanace_common and loaded functions.* globals."""
    ensure_cisco_path()
    tools = importlib.import_module("utilities.tools")
    ensure_root_first()
    common = tools.shared_instanace_common
    common.__init__()
    common.os_type = "posix"
    common.os_slash = "/"
    common.clear_screen = "clear"
    common.baseline_dir = "baseline"
    common.session_log_dir = "session-logs"
    common.sessions_limit = "4"

    module_resets = {
        "table_data": list,
        "threadLimiter": lambda: threading.BoundedSemaphore(4),
        "filename": lambda: "",
        "full_filename": lambda: "",
        "running_include": lambda: False,
        "split_files": lambda: False,
        "saveconfig": lambda: True,
        "export": lambda: False,
        "choice": lambda: "",
        "select": lambda: "",
        "interface_list": list,
        "image_filename": lambda: "",
        "require_load_inventory": lambda: False,
        "activate_release": lambda: "",
        "ftp_server": lambda: "",
        "ftp_user": lambda: "",
        "ftppass": lambda: "",
        "image_file": lambda: "",
        "ftpvrf": lambda: "default",
        "ftp_port": lambda: "22",
        "signature": lambda: "",
        "all_route": dict,
        "ip_keys": dict,
        "target_release": lambda: "",
        "folder_path": lambda: "",
        "vrf": lambda: "",
        "result": lambda: "",
    }
    for mod_name, mod in list(sys.modules.items()):
        if mod is not None and mod_name.startswith("functions."):
            for attr, factory in module_resets.items():
                if hasattr(mod, attr):
                    setattr(mod, attr, factory())


@contextmanager
def isolated_cisco_env(modules=()):
    """Context manager providing temp workspace, Rich/IO/sleep mocks, and state reset."""
    ensure_cisco_path()
    reset_cisco_state()
    tools = importlib.import_module("utilities.tools")
    common = tools.shared_instanace_common

    with temporary_cisco_workspace() as tmpdir:
        common.parentdir = tmpdir
        with ExitStack() as stack:
            stack.enter_context(patch.object(tools, "Console", FakeConsole))
            stack.enter_context(patch.object(tools, "Table", FakeTable))
            stack.enter_context(patch.object(tools, "Text", FakeText))
            stack.enter_context(patch.object(tools, "console", FakeConsole()))
            stack.enter_context(patch.object(tools, "print", lambda *a, **kw: None, create=True))
            stack.enter_context(patch.object(tools, "sleep", fast_sleep))
            stack.enter_context(patch.object(common, "remove_pycache_dirs", lambda *a, **kw: None))

            for mod in modules:
                if hasattr(mod, "parentdir"):
                    stack.enter_context(patch.object(mod, "parentdir", tmpdir))
                if hasattr(mod, "Console"):
                    stack.enter_context(patch.object(mod, "Console", FakeConsole))
                if hasattr(mod, "Table"):
                    stack.enter_context(patch.object(mod, "Table", FakeTable))
                if hasattr(mod, "Text"):
                    stack.enter_context(patch.object(mod, "Text", FakeText))
                if hasattr(mod, "Group"):
                    stack.enter_context(patch.object(mod, "Group", FakeGroup))
                if hasattr(mod, "Live"):
                    stack.enter_context(patch.object(mod, "Live", FakeLive))
                if hasattr(mod, "Panel"):
                    stack.enter_context(patch.object(mod, "Panel", FakePanel))
                if hasattr(mod, "box"):
                    stack.enter_context(patch.object(mod, "box", FakeBox))
                if hasattr(mod, "console"):
                    stack.enter_context(patch.object(mod, "console", FakeConsole(record=True)))
                if hasattr(mod, "sleep"):
                    stack.enter_context(patch.object(mod, "sleep", fast_sleep))
                if hasattr(mod, "system"):
                    stack.enter_context(patch.object(mod, "system", lambda *a, **kw: 0))

            try:
                yield tmpdir, common, tools
            finally:
                reset_cisco_state()
