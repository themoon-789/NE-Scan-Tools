# NE_Scan — All-OS Network Security Toolkit (v2.7.0-beta.2026123002)

[![CI](https://github.com/themoon-789/NE-Scan-Tools/actions/workflows/ci.yml/badge.svg)](https://github.com/themoon-789/NE-Scan-Tools/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

> ⚠️ **สำหรับการใช้งานที่ได้รับอนุญาตเท่านั้น** — ใช้งานเฉพาะบนเครือข่ายของคุณเอง หรือเครือข่ายที่คุณได้รับอนุญาตเป็นลายลักษณ์อักษรเท่านั้น

ชุดเครื่องมือตรวจสอบและวิเคราะห์ความปลอดภัยเครือข่ายแบบ **All-in-One (Python 3.11+ Standard Library — Zero External Dependencies)** ใช้งานได้ครบทั้ง **macOS**, **Windows 10/11** และ **Linux** มาพร้อมทั้ง **Offline Desktop Web UI**, **Interactive Terminal CLI**, ตัวติดตั้ง `.dmg` / `.exe` และระบบ **อัปเดตผ่าน Git / GitHub (รองรับ Stable / Beta Channel)**

---

## 📁 โครงสร้างโฟลเดอร์ (Repository Layout)

```text
NE_Scan/
├── README.md          ← หน้าหลักนี้ (ภาพรวมและทางลัดทุก OS)
├── main-all-os/       ← โค้ดหลัก All-OS ครบชุด (CLI, Offline Web UI, `ne_version.py`, DB, Cisco/SCP, Tests, Docs)
├── mac-os/            ← ตัวเปิดและสคริปต์ติดตั้งสำหรับ macOS (.command, install_mac.sh, update_mac.sh)
├── windows/           ← ตัวเปิดและสคริปต์ติดตั้งสำหรับ Windows 10/11 (.bat, .vbs, install_windows.ps1)
├── packaging/         ← สคริปต์สร้างตัวติดตั้งและแพ็กเกจ (macos/build_mac_app.py, windows/build_win_exe.py, homebrew/)
└── scripts/           ← เครื่องมือ release / dev automation (bump_version.py)
```

> `mac-os/` และ `windows/` เรียกใช้โค้ดหลักจาก `../main-all-os/` ร่วมกัน ไม่มีโค้ดซ้ำซ้อน

---

## 📦 การติดตั้งจากไฟล์ Release (`.dmg` / `.exe`)

ดาวน์โหลดไฟล์ติดตั้งสำเร็จรูปได้จาก [GitHub Releases](https://github.com/themoon-789/NE-Scan-Tools/releases):

- **macOS (`NE_Scan_v<ver>.dmg`)**: เปิดไฟล์ `.dmg` แล้วลาก **`NE_Scan.app`** (หรือ **`NE_Scan BETA.app`** สำหรับรุ่น Beta) ไปวางใน `/Applications`
- **Windows 10/11 (`NE_Scan_v<ver>.exe`)**: ดาวน์โหลดไฟล์ `.exe` แล้วดับเบิลคลิกเปิด **Desktop Web UI** ได้ทันที (หรือรันผ่าน PowerShell/CMD ด้วย `--cli` / `--version` โดยไม่ต้องติดตั้ง Python แยก)

> ⚠️ **หมายเหตุไฟล์ยังไม่ได้ Code Sign**:
> - ควรตรวจค่า SHA-256 เทียบกับ `SHA256SUMS.txt` ใน Release ก่อนรันทุกครั้ง
> - **macOS (Gatekeeper)**: คลิกขวา (Control-click) ที่แอป → **Open** → **Open** (หรือ System Settings → Privacy & Security → Open Anyway) หรือรัน `xattr -cr "/Applications/NE_Scan.app"` (ใช้ `NE_Scan BETA.app` สำหรับรุ่น Beta)
> - **Windows (SmartScreen)**: คลิก **More info** → **Run anyway**

---

## 🚀 เริ่มต้นใช้งานจากซอร์สโค้ด (Quick Start)

| ระบบปฏิบัติการ | คู่มือ | วิธีเปิดใช้งาน |
|---|---|---|
| **macOS** | [mac-os/README.md](mac-os/README.md) | รัน `python3 packaging/macos/build_mac_app.py` → ดับเบิลคลิก `mac-os/NE_Scan.app` หรือ `./mac-os/install_mac.sh` |
| **Windows 10/11** | [windows/README.md](windows/README.md) | ดับเบิลคลิก `windows\launch_windows.bat` หรือ `windows\launch_gui_windows.vbs` (รัน `install_windows.ps1` เพื่อสร้าง shortcut หรือใช้ `.exe`) |
| **Linux** | [main-all-os/README.md](main-all-os/README.md) | รัน `./main-all-os/launchers/launch_linux.sh` หรือ `python3 main-all-os/app_launcher.py` |
| **CLI ทุก OS** | [main-all-os/docs/USER_GUIDE.md](main-all-os/docs/USER_GUIDE.md) | `python3 main-all-os/main.py` หรือ `python3 main-all-os/app_launcher.py --cli` |

---

## 🔄 ช่องรับอัปเดต: Stable vs Beta (Update Channels)

| ช่อง (Channel) | ลักษณะ | เหมาะกับใคร |
|---|---|---|
| **`stable`** *(ค่าเริ่มต้น)* | อัปเดตเฉพาะเวอร์ชัน Release ตัวจริง (`vX.Y.Z`) ข้าม tag `-beta.` ทั้งหมด | ผู้ใช้งานทั่วไปและสภาพแวดล้อมจริง |
| **`beta`** *(opt-in)* | รับ Pre-release ล่วงหน้า (`vX.Y.Z-beta.YYYYMMDDNN`) พร้อมป้าย **BETA** | ผู้ทดสอบฟีเจอร์ใหม่ก่อนออก Stable |

**วิธีสลับ Channel:**
- **CLI**: `python3 main-all-os/updater.py --channel beta --check` (สลับกลับด้วย `--channel stable`) และดูสถานะด้วย `--status`
- **Desktop Web UI**: หน้า Dashboard → การ์ด **App Update** → กดปุ่ม **Beta (Pre-release)** (มีหน้าต่างให้กดยืนยันก่อนเปลี่ยน)

> การตั้งค่าช่องอัปเดตถูกบันทึกไว้ในไฟล์ config ระดับผู้ใช้ (นอกโฟลเดอร์ repository)

---

## 🏷️ การจัดการเลขเวอร์ชัน (สำหรับผู้พัฒนา)

- แหล่งความจริงเดียวของเวอร์ชันอยู่ใน [main-all-os/ne_version.py](main-all-os/ne_version.py)
- **ห้ามแก้เลขเวอร์ชันในไฟล์ต่าง ๆ ด้วยมือ** — ให้ใช้สคริปต์เดียวเท่านั้น:
  ```bash
  python3 scripts/bump_version.py 2.7.0-beta.2026123001   # สำหรับ beta
  python3 scripts/bump_version.py 2.7.0                   # สำหรับ stable
  python3 scripts/bump_version.py --check                 # ตรวจความตรงกันทุกไฟล์
  ```

---

## 🛠️ เครื่องมือที่รวมอยู่ (Tools Included)

| # | เครื่องมือ | ไฟล์ (`main-all-os/`) | ความสามารถ |
|---|---|---|---|
| — | 🖥️ Desktop Web UI | `ne_scan_gui.py` | หน้า Dashboard แบบ Offline (`127.0.0.1` + CSRF token) พร้อมสวิตช์ Stable/Beta |
| 1 | 🌐 Network Scanner | `network_scanner.py` | ค้นหา IP / MAC / Vendor / Device Type / OS |
| 2 | 🔍 Port Scanner | `port_scanner.py` | สแกน TCP & UDP + Service / Banner (รวมพอร์ตยุคใหม่ `Proxmox`, `Ollama`, `Tailscale`, `WireGuard`) |
| 3 | 🛡️ Vulnerability Scan | `vuln_scanner.py` | Default Creds, Headers, SSL/TLS, RTSP, CVEs (Hikvision, Dahua, Cisco IOS XE, FortiOS, OpenSSH, Apache) |
| 4 | 🛜 Network Device Audit | `net_device_audit.py` | ตรวจ Router / Switch / Firewall |
| 5 | 🪟 Windows Audit | `windows_audit.py` | ตรวจ Windows Hardening |
| 6 | ⚡ Quick Full Scan | `main.py` | สแกน Port + Vuln ต่อเป้าหมายเดียว |
| 7 | 📊 Subnet Full Scan | `main.py` | สแกนทั้ง Subnet พร้อมสรุป Vendor และพอร์ตเสี่ยง |
| 8 | 🔭 Continuous Monitor | `monitor.py` | เฝ้าระวังอุปกรณ์เข้า/ออกแบบ Real-time (พร้อม Vendor) |
| 9 | 📄 HTML Report | `report_generator.py` | แปลงไฟล์ JSON เป็นรายงาน HTML Dashboard |
| A | 📡 Broadcast Monitor | `bcast_simple.py` / `broadcast_monitor.py` | ตรวจจับ Broadcast Storm / ARP Flood |
| B | 🗺️ Network Map | `network_mapper.py` | แผนผังเครือข่าย ASCII / Interactive HTML5 / Mermaid |
| C | 🖧 Cisco IOS Toolkit | `extras/CiscoIOS_v0.6/main.py` | จัดการ Cisco IOS/IOS-XE (Baseline, Upgrade, ACL, Monitor) |
| D | 📦 SCP/SFTP Server | `extras/siraspaces/scp_server.py` | เซิร์ฟเวอร์ SCP/SFTP สำหรับ Cisco IOS/IOS-XE/NX-OS |
| E | 🔎 IP/MAC/Subnet Lookup | `lookup_tool.py` | ฐานข้อมูลกลาง `mac_ip_db.py` (2,040 OUI / 69 vendors, IPv4/IPv6 RFC, Cisco Wildcard Mask, `--update-oui`) |
| F | 🔒 Security Monitor | `security_monitor.py` | ตรวจ Webcam/Mic & Failed Logon (Windows) |
| U | 🔄 App Updater | `updater.py` | ตรวจสอบและอัปเดตแอปผ่าน Git/GitHub (`--check` / `--apply` / `--status` / `--channel`) |

---

## 📦 Optional Dependencies (เฉพาะเครื่องมือเสริมใน `extras/`)

Core ทั้งหมดทำงานได้ทันทีโดย**ไม่ต้องติดตั้ง package เพิ่ม** — หากต้องการใช้งาน Cisco Toolkit หรือ SCP/SFTP Server จริง ให้ติดตั้งเพิ่มเติม:

```bash
pip install -r main-all-os/extras/CiscoIOS_v0.6/requirements.txt
pip install -r main-all-os/extras/siraspaces/requirements.txt
```

---

## 🔐 ความปลอดภัยของไฟล์ (.gitignore)

ไฟล์สำคัญและไฟล์ผลลัพธ์จะถูกกันไม่ให้ commit อัตโนมัติ ได้แก่ `credential.json`, `**/credential.json`, `*.pem`, `*.log`, `*.json`, `*.csv`, `logs/`, `session-logs/`, `baseline/`, `output/`, `NE_Scan*.app/`, `*.dmg`, `*.exe` และ `*.zip`

---

## 🧪 การทดสอบ (Mocked Unit Tests & Coverage)

```bash
cd main-all-os
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 tests/verify_coverage.py
```

เทสต์ทั้งหมดใช้ mock จึงไม่มีการสแกนหรือเชื่อมต่ออุปกรณ์จริง

---

## 📚 เอกสารเพิ่มเติม

- [main-all-os/docs/SDLC_ARCHITECTURE.md](main-all-os/docs/SDLC_ARCHITECTURE.md) — พิมพ์เขียว Enterprise DevSecOps SDLC & Open-Core Architecture
- [main-all-os/docs/USER_GUIDE.md](main-all-os/docs/USER_GUIDE.md) — คู่มือการใช้งานฉบับเต็ม
- [main-all-os/docs/UPDATE_GUIDE.md](main-all-os/docs/UPDATE_GUIDE.md) — คู่มือการอัปเดตแอป การสลับ Channel การเชื่อมต่อ Git และการออก Release
- [main-all-os/docs/ROADMAP_v3.md](main-all-os/docs/ROADMAP_v3.md) — แผนพัฒนา NE_Scan v3.0
- [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)
- [mac-os/README.md](mac-os/README.md) — คู่มือสำหรับ macOS
- [windows/README.md](windows/README.md) — คู่มือสำหรับ Windows 10/11
