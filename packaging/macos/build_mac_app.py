#!/usr/bin/env python3
"""
NE_Scan — Pure-Python macOS .app Bundle Builder
===============================================
สร้างโปรแกรม macOS NE_Scan.app ที่ดับเบิลคลิกเปิดใช้งานได้ทันที
พร้อมไอคอน AppIcon.icns และตัวเลือกสร้างไฟล์ .dmg (ไม่ใช้ pyinstaller / third-party)

Usage:
    python3 packaging/macos/build_mac_app.py
    python3 packaging/macos/build_mac_app.py --dmg
    python3 packaging/macos/build_mac_app.py --output /Applications/NE_Scan.app
"""

import argparse
import math
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zlib

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(THIS_DIR, "..", ".."))
DEFAULT_CORE_DIR = (
    THIS_DIR
    if os.path.isfile(os.path.join(THIS_DIR, "app_launcher.py"))
    else os.path.join(REPO_ROOT, "main-all-os")
)
DEFAULT_MAC_DIR = os.path.join(REPO_ROOT, "mac-os")
if DEFAULT_CORE_DIR not in sys.path:
    sys.path.insert(0, DEFAULT_CORE_DIR)

import mac_ip_db  # noqa: E402
import ne_version  # noqa: E402

ROOT_PAYLOAD_FILES = [
    "app_launcher.py",
    "ne_scan_gui.py",
    "main.py",
    "ne_paths.py",
    "ne_version.py",
    "mac_ip_db.py",
    "lookup_tool.py",
    "updater.py",
    "network_scanner.py",
    "port_scanner.py",
    "vuln_scanner.py",
    "net_device_audit.py",
    "windows_audit.py",
    "security_monitor.py",
    "monitor.py",
    "report_generator.py",
    "bcast_simple.py",
    "broadcast_monitor.py",
    "network_mapper.py",
    "README.md",
    "LICENSE",
]

IGNORE_NAMES = (
    "__pycache__", "*.pyc", ".DS_Store",
    "credential.json", "remoteServer.json", "devices_ip.txt",
    "deploy_commands.txt", "oui_cache.json", "monitor_baseline.json",
    "gui_launch.log", "gui_server.state",
    "*.pem", "*.key", "*.p12", "*.pfx",
    "*.log", "*.csv", "*.state", "*.tmp", "*.bak",
    "logs", "session-logs", "baseline",
)


def _png_chunk(tag, data):
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def generate_icon_png(png_path, size=512):
    """สร้างไอคอน RGBA PNG แบบ Radar/Shield ด้วย Pure Python (zlib + struct)"""
    cx = cy = (size - 1) / 2.0
    radius = size * 0.44
    corner = size * 0.20
    half = size * 0.46

    rows = bytearray()
    for y in range(size):
        rows.append(0)  # filter byte: None
        dy = y - cy
        for x in range(size):
            dx = x - cx
            # Rounded square signed distance
            ax = max(abs(dx) - (half - corner), 0.0)
            ay = max(abs(dy) - (half - corner), 0.0)
            box_d = math.hypot(ax, ay) - corner
            if box_d > 1.0:
                rows.extend((0, 0, 0, 0))
                continue

            # Dark navy gradient background
            t = y / max(1, size - 1)
            r = int(10 + 10 * t)
            g = int(18 + 20 * t)
            b = int(38 + 30 * t)
            a = 255 if box_d <= 0.0 else int(255 * (1.0 - box_d))

            # Subtle border glow
            if -6.0 < box_d <= 0.0:
                r, g, b = 46, 128, 200

            dist = math.hypot(dx, dy)
            angle = math.atan2(dy, dx)

            # Radar concentric rings
            for frac in (0.30, 0.56, 0.82):
                ring_d = abs(dist - radius * frac)
                if ring_d < size * 0.011:
                    r, g, b = 56, 189, 248

            # Crosshair lines
            if dist < radius * 0.84 and (abs(dx) < size * 0.006 or abs(dy) < size * 0.006):
                r, g, b = 34, 110, 165

            # Radar sweep wedge (-0.9 to -0.1 rad)
            if dist < radius * 0.82 and -0.95 <= angle <= -0.15:
                strength = (angle + 0.95) / 0.80
                r = int(r + (52 - r) * 0.45 * strength)
                g = int(g + (211 - g) * 0.45 * strength)
                b = int(b + (153 - b) * 0.45 * strength)

            # Center dot & detected host blip
            blip_d = math.hypot(dx - radius * 0.36, dy + radius * 0.28)
            if dist < size * 0.036 or blip_d < size * 0.030:
                r, g, b = 52, 211, 153

            rows.extend((min(255, r), min(255, g), min(255, b), max(0, min(255, a))))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), level=6)
    png_bytes = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")

    parent = os.path.dirname(png_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(png_path, "wb") as f:
        f.write(png_bytes)
    return png_path


def build_icns(png_path, icns_path):
    """แปลง PNG เป็น macOS .icns หลายความละเอียดด้วย sips + iconutil"""
    if not (shutil.which("sips") and shutil.which("iconutil")):
        return False
    sizes = [16, 32, 128, 256, 512]
    with tempfile.TemporaryDirectory() as tmp:
        iconset = os.path.join(tmp, "AppIcon.iconset")
        os.makedirs(iconset, exist_ok=True)
        try:
            for sz in sizes:
                out_1x = os.path.join(iconset, f"icon_{sz}x{sz}.png")
                subprocess.run(
                    ["sips", "-z", str(sz), str(sz), png_path, "--out", out_1x],
                    check=True, capture_output=True,
                )
                out_2x = os.path.join(iconset, f"icon_{sz}x{sz}@2x.png")
                subprocess.run(
                    ["sips", "-z", str(sz * 2), str(sz * 2), png_path, "--out", out_2x],
                    check=True, capture_output=True,
                )
            subprocess.run(
                ["iconutil", "-c", "icns", iconset, "-o", icns_path],
                check=True, capture_output=True,
            )
            return os.path.isfile(icns_path)
        except Exception:
            return False


def create_info_plist(plist_path, version=None, ui_element=False):
    """สร้างไฟล์ Info.plist สำหรับ macOS .app (เลขเวอร์ชันล้วนตามสเปก Apple + ป้าย BETA ในชื่อแอป)"""
    raw_ver = version or ne_version.__version__
    numeric_ver = ne_version.base_version(raw_ver)
    app_title = ne_version.display_app_name(raw_ver)
    plist = {
        "CFBundleName": app_title,
        "CFBundleDisplayName": app_title,
        "CFBundleIdentifier": "com.nescan.allos",
        "CFBundleVersion": numeric_ver,
        "CFBundleShortVersionString": numeric_ver,
        "CFBundlePackageType": "APPL",
        "CFBundleExecutable": "NE_Scan",
        "CFBundleIconFile": "AppIcon",
        "LSMinimumSystemVersion": "12.0",
        "NSHighResolutionCapable": True,
        "LSApplicationCategoryType": "public.app-category.utilities",
    }
    if ui_element:
        plist["LSUIElement"] = True
    parent = os.path.dirname(plist_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(plist_path, "wb") as f:
        plistlib.dump(plist, f)
    return plist_path


COCOA_LAUNCHER_OBJC = r"""#import <Cocoa/Cocoa.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

@interface AppDelegate : NSObject <NSApplicationDelegate>
@property (nonatomic, copy) NSString *cliPath;
@property (nonatomic, strong) NSTask *serverTask;
@property (nonatomic, assign) BOOL userQuitting;
- (instancetype)initWithCliPath:(NSString *)cliPath;
@end

@implementation AppDelegate

- (instancetype)initWithCliPath:(NSString *)cliPath {
    self = [super init];
    if (self) {
        _cliPath = [cliPath copy];
    }
    return self;
}

- (NSString *)resolveHomeDir {
    const char *envHome = getenv("NE_SCAN_HOME");
    if (envHome && envHome[0] != '\0') {
        return [NSString stringWithUTF8String:envHome];
    }
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    NSString *appParent = [bundlePath stringByDeletingLastPathComponent];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *userApps = [NSHomeDirectory() stringByAppendingPathComponent:@"Applications"];
    if ([appParent isEqualToString:@"/Applications"] ||
        [appParent isEqualToString:userApps] ||
        ![fm isWritableFileAtPath:appParent]) {
        return [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/NE_Scan"];
    }
    NSString *devCore = [[appParent stringByAppendingPathComponent:@"../main-all-os"] stringByStandardizingPath];
    BOOL isDir = NO;
    if ([fm fileExistsAtPath:devCore isDirectory:&isDir] && isDir) {
        return devCore;
    }
    return appParent;
}

- (NSURL *)currentDashboardURL {
    NSString *stateFile = [[[self resolveHomeDir] stringByAppendingPathComponent:@"data"]
        stringByAppendingPathComponent:@"gui_server.state"];
    NSData *data = [NSData dataWithContentsOfFile:stateFile];
    if (data) {
        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if ([obj isKindOfClass:[NSDictionary class]]) {
            NSString *urlStr = obj[@"url"];
            if ([urlStr isKindOfClass:[NSString class]] && urlStr.length > 0) {
                NSURL *parsed = [NSURL URLWithString:urlStr];
                if (parsed) {
                    return parsed;
                }
            }
        }
    }
    return [NSURL URLWithString:@"http://127.0.0.1:8765/"];
}

- (void)openDashboardAction:(id)sender {
    (void)sender;
    [[NSWorkspace sharedWorkspace] openURL:[self currentDashboardURL]];
}

- (void)setupMainMenu {
    NSMenu *menubar = [[NSMenu alloc] init];
    NSMenuItem *appMenuItem = [[NSMenuItem alloc] init];
    [menubar addItem:appMenuItem];
    [NSApp setMainMenu:menubar];

    NSMenu *appMenu = [[NSMenu alloc] init];
    NSMenuItem *openItem = [[NSMenuItem alloc]
        initWithTitle:@"Open Web Dashboard"
        action:@selector(openDashboardAction:)
        keyEquivalent:@"o"];
    openItem.target = self;
    [appMenu addItem:openItem];
    [appMenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *quitItem = [[NSMenuItem alloc]
        initWithTitle:@"Quit NE_Scan"
        action:@selector(terminate:)
        keyEquivalent:@"q"];
    [appMenu addItem:quitItem];
    [appMenuItem setSubmenu:appMenu];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    [self setupMainMenu];

    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:self.cliPath];
    task.arguments = @[@"--gui-child"];
    __weak AppDelegate *weakSelf = self;
    task.terminationHandler = ^(NSTask *ended) {
        dispatch_async(dispatch_get_main_queue(), ^{
            AppDelegate *strongSelf = weakSelf;
            if (!strongSelf) {
                return;
            }
            int code = ended.terminationStatus;
            if (!strongSelf.userQuitting && code != 0 && code != 42) {
                NSAlert *alert = [[NSAlert alloc] init];
                alert.messageText = @"NE_Scan";
                alert.informativeText = @"ไม่สามารถเปิด NE_Scan Web UI ได้ กรุณาตรวจสอบไฟล์ log ใน data/gui_launch.log";
                alert.alertStyle = NSAlertStyleCritical;
                [alert runModal];
            }
            [NSApp terminate:nil];
        });
    };
    NSError *err = nil;
    if (![task launchAndReturnError:&err]) {
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = @"NE_Scan";
        alert.informativeText = err ? err.localizedDescription : @"Failed to launch NE_Scan Web UI.";
        alert.alertStyle = NSAlertStyleCritical;
        [alert runModal];
        [NSApp terminate:nil];
        return;
    }
    self.serverTask = task;
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)flag {
    (void)sender;
    (void)flag;
    [self openDashboardAction:nil];
    return YES;
}

- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender {
    (void)sender;
    self.userQuitting = YES;
    if (self.serverTask && self.serverTask.running) {
        pid_t pid = self.serverTask.processIdentifier;
        if (pid > 0) {
            kill(pid, SIGINT);
            for (int i = 0; i < 30 && self.serverTask.running; i++) {
                usleep(50000);
            }
            if (self.serverTask.running) {
                kill(pid, SIGTERM);
                for (int i = 0; i < 10 && self.serverTask.running; i++) {
                    usleep(50000);
                }
            }
        }
    }
    return NSTerminateNow;
}

@end

static NSString *resolveSelfDir(void) {
    uint32_t size = 0;
    _NSGetExecutablePath(NULL, &size);
    char *buf = (char *)malloc((size_t)size + 1);
    NSString *selfDir = nil;
    if (buf && _NSGetExecutablePath(buf, &size) == 0) {
        char resolved[PATH_MAX];
        if (realpath(buf, resolved) != NULL) {
            selfDir = [[NSString stringWithUTF8String:resolved] stringByDeletingLastPathComponent];
        } else {
            selfDir = [[NSString stringWithUTF8String:buf] stringByDeletingLastPathComponent];
        }
    }
    free(buf);
    if (!selfDir) {
        selfDir = [[[NSBundle mainBundle] executablePath] stringByDeletingLastPathComponent];
    }
    return selfDir;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *selfDir = resolveSelfDir();
        NSString *cliPath = [selfDir stringByAppendingPathComponent:@"NE_Scan_cli"];
        if (argc > 1 &&
            strncmp(argv[1], "-psn_", 5) != 0 &&
            strncmp(argv[1], "-Apple", 6) != 0 &&
            strncmp(argv[1], "-NS", 3) != 0) {
            char **newArgv = (char **)calloc((size_t)argc + 1, sizeof(char *));
            if (!newArgv) {
                return 1;
            }
            newArgv[0] = strdup([cliPath UTF8String]);
            for (int i = 1; i < argc; i++) {
                newArgv[i] = strdup(argv[i]);
            }
            execv([cliPath UTF8String], newArgv);
            perror("execv NE_Scan_cli");
            return 1;
        }
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        AppDelegate *delegate = [[AppDelegate alloc] initWithCliPath:cliPath];
        [app setDelegate:delegate];
        [app run];
    }
    return 0;
}
"""


def compile_cocoa_launcher(output_bin_path):
    """คอมไพล์ Native Cocoa Wrapper (Objective-C) เพื่อไม่ให้ macOS ขึ้น Not Responding และรองรับ reopen/Quit"""
    if sys.platform != "darwin" or not shutil.which("clang"):
        return False
    parent = os.path.dirname(output_bin_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        src_path = os.path.join(tmpdir, "ne_scan_cocoa.m")
        with open(src_path, "w", encoding="utf-8") as fh:
            fh.write(COCOA_LAUNCHER_OBJC)
        base_flags = [
            "clang",
            "-fobjc-arc",
            "-O2",
            "-Wall",
            "-Wextra",
            "-framework",
            "Cocoa",
            src_path,
            "-o",
            output_bin_path,
        ]
        compiled = False
        for arch_flags in (["-arch", "arm64", "-arch", "x86_64"], []):
            try:
                res = subprocess.run(
                    base_flags[:1] + arch_flags + base_flags[1:],
                    capture_output=True,
                    text=True,
                )
                if res.returncode == 0 and os.path.isfile(output_bin_path):
                    compiled = True
                    break
            except OSError:
                return False
        if not compiled:
            return False
    mode = os.stat(output_bin_path).st_mode
    os.chmod(output_bin_path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    codesign = shutil.which("codesign")
    if codesign:
        subprocess.run([codesign, "--force", "-s", "-", output_bin_path], capture_output=True, text=True)
    return True


def create_launcher_script(launcher_path):
    """สร้าง executable shell script หา python3, reuse instance เดิม หรือรัน Web UI เบื้องหลัง"""
    script = r"""#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONTENTS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_BUNDLE="$(cd "$CONTENTS_DIR/.." && pwd)"
APP_PARENT="$(cd "$APP_BUNDLE/.." && pwd)"
APP_DIR="$CONTENTS_DIR/Resources/app"

PYTHON=""
for cand in /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null || true)" /usr/bin/python3; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    PYTHON="$cand"
    break
  fi
done

if [ -z "$PYTHON" ]; then
  /usr/bin/osascript -e 'display alert "NE_Scan" message "ไม่พบ Python 3 ในเครื่อง กรุณาติดตั้ง Python 3.8+ จาก python.org หรือ Homebrew (brew install python)" as critical' >/dev/null 2>&1 || true
  exit 1
fi

if [ "$APP_PARENT" = "/Applications" ] || [ "$APP_PARENT" = "$HOME/Applications" ] || [ ! -w "$APP_PARENT" ]; then
  export NE_SCAN_HOME="$HOME/Documents/NE_Scan"
elif [ -d "$APP_PARENT/../main-all-os" ]; then
  export NE_SCAN_HOME="$(cd "$APP_PARENT/../main-all-os" && pwd)"
else
  export NE_SCAN_HOME="$APP_PARENT"
fi

export PYTHONUNBUFFERED=1
mkdir -p "$NE_SCAN_HOME/output" "$NE_SCAN_HOME/data"
LOG_FILE="$NE_SCAN_HOME/data/gui_launch.log"
STATE_FILE="$NE_SCAN_HOME/data/gui_server.state"

cd "$APP_DIR"
if [ "$#" -gt 0 ] && [ "${1:-}" != "--gui-child" ]; then
  exec "$PYTHON" "$APP_DIR/app_launcher.py" "$@"
fi

LIVE_URL="$("$PYTHON" -c '
import json, os, sys, urllib.request
state_file = sys.argv[1]
candidates = []
if os.path.isfile(state_file):
    try:
        with open(state_file, "r", encoding="utf-8") as fh:
            url = (json.load(fh) or {}).get("url", "")
            if url:
                candidates.append(url)
    except Exception:
        pass
if "http://127.0.0.1:8765/" not in candidates:
    candidates.append("http://127.0.0.1:8765/")
for url in candidates:
    try:
        with urllib.request.urlopen(url.rstrip("/") + "/api/status", timeout=1.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        if isinstance(data, dict) and data.get("app_name") == "NE_Scan":
            print(url)
            sys.exit(0)
    except Exception:
        pass
if os.path.isfile(state_file):
    try:
        os.remove(state_file)
    except OSError:
        pass
' "$STATE_FILE" 2>/dev/null || true)"

if [ "${1:-}" = "--gui-child" ]; then
  if [ -n "$LIVE_URL" ]; then
    /usr/bin/open "$LIVE_URL" >/dev/null 2>&1 || true
    exit 42
  fi
  exec "$PYTHON" "$APP_DIR/app_launcher.py" >>"$LOG_FILE" 2>&1
fi

if [ -n "$LIVE_URL" ]; then
  /usr/bin/open "$LIVE_URL" >/dev/null 2>&1 || true
  exit 0
fi

SERVER_PID="$("$PYTHON" -c '
import os, subprocess, sys
log_file, app_dir = sys.argv[1], sys.argv[2]
with open(log_file, "ab") as lf, open("/dev/null", "rb") as dn:
    proc = subprocess.Popen(
        [sys.executable, os.path.join(app_dir, "app_launcher.py")],
        cwd=app_dir,
        stdin=dn,
        stdout=lf,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        close_fds=True,
    )
print(proc.pid)
' "$LOG_FILE" "$APP_DIR")"

READY=""
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    break
  fi
  if [ -s "$STATE_FILE" ]; then
    READY="1"
    break
  fi
  sleep 0.2
done

if [ -z "$READY" ] && ! kill -0 "$SERVER_PID" 2>/dev/null; then
  /usr/bin/osascript -e 'display alert "NE_Scan" message "ไม่สามารถเปิด NE_Scan Web UI ได้ กรุณาตรวจสอบไฟล์ log ใน data/gui_launch.log" as critical' >/dev/null 2>&1 || true
  exit 1
fi

exit 0
"""
    parent = os.path.dirname(launcher_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(launcher_path, "w", encoding="utf-8") as f:
        f.write(script)
    mode = os.stat(launcher_path).st_mode
    os.chmod(launcher_path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return launcher_path


def copy_app_payload(src_root, dest_dir):
    """คัดลอกโค้ดและไฟล์จำเป็นเข้า NE_Scan.app/Contents/Resources/app"""
    if os.path.exists(dest_dir):
        shutil.rmtree(dest_dir)
    os.makedirs(dest_dir, exist_ok=True)

    for fname in ROOT_PAYLOAD_FILES:
        src_file = os.path.join(src_root, fname)
        if os.path.isfile(src_file):
            shutil.copy2(src_file, os.path.join(dest_dir, fname))

    for folder in ("data", "docs", "extras"):
        src_folder = os.path.join(src_root, folder)
        if os.path.isdir(src_folder):
            shutil.copytree(
                src_folder,
                os.path.join(dest_dir, folder),
                ignore=shutil.ignore_patterns(*IGNORE_NAMES),
            )
    return dest_dir


def build_app_bundle(src_root=None, output_app_path=None, include_icon=True):
    """สร้าง macOS NE_Scan.app bundle ครบชุด"""
    src = os.path.abspath(src_root or DEFAULT_CORE_DIR)
    app_path = os.path.abspath(output_app_path or os.path.join(DEFAULT_MAC_DIR, "NE_Scan.app"))
    contents = os.path.join(app_path, "Contents")
    macos_dir = os.path.join(contents, "MacOS")
    res_dir = os.path.join(contents, "Resources")

    if os.path.exists(app_path):
        shutil.rmtree(app_path)
    os.makedirs(macos_dir, exist_ok=True)
    os.makedirs(res_dir, exist_ok=True)

    launcher_path = os.path.join(macos_dir, "NE_Scan")
    cocoa_ok = compile_cocoa_launcher(launcher_path)
    if cocoa_ok:
        create_launcher_script(os.path.join(macos_dir, "NE_Scan_cli"))
    else:
        create_launcher_script(launcher_path)
    create_info_plist(
        os.path.join(contents, "Info.plist"),
        version=mac_ip_db.APP_VERSION,
        ui_element=not cocoa_ok,
    )
    copy_app_payload(src, os.path.join(res_dir, "app"))

    icon_ok = False
    if include_icon:
        png_path = os.path.join(res_dir, "AppIcon.png")
        generate_icon_png(png_path, size=512)
        icon_ok = build_icns(png_path, os.path.join(res_dir, "AppIcon.icns"))
        if os.path.isfile(png_path):
            os.remove(png_path)

    return {"app_path": app_path, "icon_built": icon_ok, "cocoa_launcher": cocoa_ok}


def build_dmg(app_path, dmg_path, volname=None, staged_app_name=None):
    """สร้างไฟล์ .dmg ติดตั้งบน macOS ด้วย hdiutil"""
    if not shutil.which("hdiutil"):
        return False
    if os.path.exists(dmg_path):
        os.remove(dmg_path)
    volume_label = volname or ne_version.display_app_name()
    bundle_name = staged_app_name or f"{ne_version.display_app_name()}.app"
    with tempfile.TemporaryDirectory() as stage:
        shutil.copytree(app_path, os.path.join(stage, bundle_name))
        res = subprocess.run(
            [
                "hdiutil", "create",
                "-volname", volume_label,
                "-srcfolder", stage,
                "-ov", "-format", "UDZO",
                dmg_path,
            ],
            capture_output=True, text=True,
        )
        return res.returncode == 0 and os.path.isfile(dmg_path)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build standalone macOS NE_Scan.app bundle")
    parser.add_argument("--output", help="Path ปลายทางสำหรับ NE_Scan.app")
    parser.add_argument("--dmg", action="store_true", help="สร้างไฟล์ .dmg สำหรับแจกจ่าย")
    parser.add_argument("--no-icon", action="store_true", help="ข้ามการสร้าง AppIcon.icns")
    args = parser.parse_args(argv)

    info = build_app_bundle(DEFAULT_CORE_DIR, output_app_path=args.output, include_icon=not args.no_icon)
    print(f"Built macOS app: {info['app_path']} (icon={info['icon_built']})")

    if args.dmg:
        dmg_dir = os.path.dirname(info["app_path"])
        dmg_path = os.path.join(dmg_dir, f"NE_Scan_v{mac_ip_db.APP_VERSION}.dmg")
        ok = build_dmg(info["app_path"], dmg_path)
        print(f"DMG {'created' if ok else 'failed'}: {dmg_path}")
        if not ok:
            sys.exit(1)


if __name__ == "__main__":
    main()
