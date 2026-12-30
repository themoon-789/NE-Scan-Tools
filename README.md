<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/pictures/hero-phone.svg">
    <img src="docs/pictures/hero.svg" width="100%" alt="NE_Scan — Endless Network Visibility &amp; Security Toolkit for macOS, Windows, and Linux featuring a glowing Infinity network emblem over a cyber grid horizon.">
  </picture>
</p>

```sh
git clone https://github.com/themoon-789/NE-Scan-Tools.git && cd NE-Scan-Tools && python3 main-all-os/app_launcher.py
```

<p align="center">
  วางคำสั่งนี้ใน Terminal หรือดาวน์โหลดตัวติดตั้ง — ฟรีและ Open Source บน macOS, Windows 10/11 และ Linux
</p>

<p align="center">
  <a href="#get-it"><b>Get it</b></a> &nbsp;&nbsp;
  <a href="#desktop">Desktop App</a> &nbsp;&nbsp;
  <a href="#topology">Topology</a> &nbsp;&nbsp;
  <a href="#security">Security</a> &nbsp;&nbsp;
  <a href="#compare">Compare</a> &nbsp;&nbsp;
  <a href="#tools">Tools</a> &nbsp;&nbsp;
  <a href="#docs">Docs</a>
</p>

---

# NE_Scan — All-OS Network Security Toolkit (v2.7.1)

[![CI](https://github.com/themoon-789/NE-Scan-Tools/actions/workflows/ci.yml/badge.svg)](https://github.com/themoon-789/NE-Scan-Tools/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

> ⚠️ **สำหรับการใช้งานที่ได้รับอนุญาตเท่านั้น** — ใช้งานเฉพาะบนเครือข่ายของคุณเอง หรือเครือข่ายที่คุณได้รับอนุญาตเป็นลายลักษณ์อักษรเท่านั้น

## เบา เร็ว และไร้ External Dependencies

ถ้าคุณเบื่อเครื่องมือสแกนเครือข่ายที่ต้องติดตั้ง Java หรือ Electron หนักๆ **NE_Scan** ใช้แกน **Python 3.11+ Standard Library ล้วน (0 External CLI Dependencies)** คู่กับ **Standalone Native Desktop App (`PySide6 / Qt 6`)** เปิดหน้าต่างโปรแกรมจริงโดยไม่ต้องเปิด Browser และไม่มี HTTP Server ภายใน

<p>
<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/pictures/numbers-dark-phone.svg">
  <source media="(max-width: 600px)" srcset="docs/pictures/numbers-light-phone.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/pictures/numbers-dark.svg">
  <img src="docs/pictures/numbers-light.svg" width="100%" alt="0 external core packages, 16+ security and network tools, 2,040 OUI prefixes across 69 vendors, 141 common ports, and 100% AST test coverage.">
</picture>
</p>

<a id="desktop"></a>

## Standalone Native Desktop App (PySide6 / Qt 6)

เปิดหน้าต่างโปรแกรม Native แท้บน macOS, Windows และ Linux พร้อม **Infinity (`∞`) branding**, สวิตช์ธีม **System / Dark / Light**, **Menu Bar / System Tray** (ปิดหน้าต่างแล้วยังทำงานพื้นหลังได้), **Embedded Console** (`scp_server.py`, `monitor.py`) และ **OS Terminal Launchers** — **ไม่มี HTTP Server และไม่เปิด Browser** พร้อมครบทุกเครื่องมือเทียบเท่า CLI ทั้ง 12 หน้า และสวิตช์อัปเดต **Stable / Beta**

<p align="center">
  <img src="docs/pictures/webui-real.png" width="100%" alt="NE_Scan Offline Desktop Web UI Dashboard running on localhost showing Local IP, Default Subnet, 2,040 OUI Database, IP Intelligence, Quick Actions, and Stable/Beta App Update controls.">
</p>

<a id="topology"></a>

## แผนผังเครือข่าย Interactive พร้อมระบุ MAC & Vendor

นำเข้าผลสแกนหรือสแกนสดเพื่อจับคู่ **MAC Address → Vendor & Device Type** พร้อมตารางกรองข้อมูลใน Native Desktop App และเปิดแผนผัง **Interactive HTML5/SVG** (รองรับ Tree / Radial / Cluster และ Export เป็น SVG, PNG, Mermaid `.mmd`)

<p align="center">
  <img src="docs/pictures/webui-topology-real.png" width="100%" alt="NE_Scan Web UI Topology Mapper tab showing Office-LAN summary, vendor counts, and searchable MAC-to-Vendor device table.">
</p>

<p align="center">
  <img src="docs/pictures/topology-map-real.png" width="100%" alt="NE_Scan Interactive HTML5 Topology Map rendering Office-LAN with Tree view, category clusters, IP/MAC/Vendor node cards, and device inspector panel.">
</p>

```sh
sudo python3 main-all-os/network_mapper.py -t 192.168.1.0/24 --name Office-LAN --mermaid map.mmd
```

<a id="security"></a>

## Local-Only & Hardened Security โดยค่าเริ่มต้น

เครื่องมือตรวจสอบเครือข่ายไม่ควรกลายเป็นช่องโหว่เสียเอง **NE_Scan** ออกแบบให้ปิดความเสี่ยงตั้งแต่ระดับค่าเริ่มต้น

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/pictures/security-dark.svg">
  <img src="docs/pictures/security-light.svg" width="100%" alt="NE_Scan built-in security controls: Loopback and CSRF Guard, realpath path and XSS hardening, owner-locked updates with SHA256SUMS, and SSH RejectPolicy with log redaction.">
</picture>
</p>

- **In-Process Standalone Desktop**: แอพ Native (`ne_scan_desktop.py` + `ne_desktop/`) เรียกโค้ดสแกนในโปรเซสผ่าน `QThreadPool` — ไม่เปิดพอร์ตฟัง HTTP และไม่เด้งเข้า Browser
- **Safe Output & Reports**: บังคับ path ให้อยู่ภายในโฟลเดอร์ที่อนุญาตด้วย `os.path.realpath`, escape HTML ป้องกัน Stored XSS และป้องกัน CSV Formula Injection
- **Owner-Locked Updater**: `updater.py` ตรวจเจ้าของ repo (`themoon-789`) + `--ff-only` บน git working tree ที่สะอาด พร้อมไฟล์ `SHA256SUMS.txt` และ CycloneDX SBOM ใน Release
- **SSH & Secret Hygiene**: Cisco Toolkit ใช้ `RejectPolicy` สำหรับ SSH host key พร้อมลบ credential ออกจาก session log และมี CI secret guard กันไฟล์สำคัญหลุดเข้า Git

<a id="compare"></a>

## ลองเทียบดูได้ (Compare NE_Scan)

| | **NE_Scan** | Heavy GUI Scanners | Single-Purpose CLI |
| --- | --- | --- | --- |
| **ราคา & License** | **ฟรี, Open Source (MIT)** | ฟรีบางส่วน / เสียรายปีสำหรับฟีเจอร์ทีม | ฟรี (มักขาด UI รวมศูนย์) |
| **Core Dependencies** | **0 (Python 3.11+ Stdlib ล้วน)** | ต้องติดตั้ง Runtime / GUI Framework หนัก | มักต้องลง Binary / Libs แยกหลายตัว |
| **รูปแบบการใช้งาน** | **Native Desktop App (PySide6) + Interactive CLI + Flags** | Desktop App หรือ CLI แยกส่วน | CLI อย่างเดียว |
| **ชุดเครื่องมือในตัว** | **Scan + Vuln + Topology + Monitor + OUI + Cisco** | เน้นอย่างใดอย่างหนึ่ง | ต้องต่อท่อหลายสคริปต์เอง |
| **ระบบอัปเดต** | **สลับ Stable / Beta ในแอปพร้อมตรวจ SHA-256** | โหลดติดตั้งใหม่เอง | อัปเดตผ่าน Package Manager ทีละตัว |

<a id="tools"></a>

## ครบทุกเครื่องมือในที่เดียว

- **Network Discovery & OS Fingerprinting** (`network_scanner.py`) — ค้นหาอุปกรณ์ใน subnet พร้อม IP, MAC, Vendor, ประเภทอุปกรณ์ และ OS
- **TCP/UDP Port & Banner Scanner + PDF Report** (`port_scanner.py`, `ne_pdf.py`) — ตรวจจับ 415 service ports พร้อมพอร์ตยุคใหม่ และส่งออกรายงาน **PDF 1.4 (`--pdf` / ปุ่ม Export PDF)** แบบ Zero-Dependency
- **Vulnerability Scanner** (`vuln_scanner.py`) — ตรวจ Default Credentials, Security Headers, SSL/TLS, RTSP และ CVEs (Cisco IOS XE/ISE/ASA, FortiOS, PAN-OS, Ivanti, Hikvision, Dahua, OpenSSH, Apache Tomcat)
- **Network Device & Windows Audit** (`net_device_audit.py`, `windows_audit.py`) — ตรวจ Router/Switch/Firewall และตรวจสอบ Windows Hardening
- **Continuous Monitor & Broadcast Alert** (`monitor.py`, `bcast_simple.py`, `broadcast_monitor.py`) — เฝ้าระวังอุปกรณ์เข้า/ออก Real-time และตรวจจับ Broadcast Storm / ARP Flood
- **IP / MAC / OUI / Threat Intel Lookup** (`lookup_tool.py`, `mac_ip_db.py`, `ne_intel.py`) — ฐานข้อมูลกลาง 2,070 OUI / 69 vendors (December 2026), **IPinfo 4-CSV Offline DB**, และ opt-in **IPinfo Live / VirusTotal v3** (เก็บ API keys เฉพาะในเครื่อง `data/api_keys.json` gitignored `0600`) พร้อมการ์ด 4 KPI และแท็บ Threat & Privacy ในแอป
- **HTML Dashboard Report** (`report_generator.py`) — แปลง JSON ผลสแกนเป็นรายงาน HTML แบบ Interactive ได้ในคลิกเดียว
- **Cisco IOS Toolkit & SCP/SFTP Server** (`extras/CiscoIOS_v0.6/`, `extras/siraspaces/scp_server.py`) — จัดการ Baseline, Upgrade, ACL, Monitor และรับ-ส่งไฟล์ IOS/IOS-XE/NX-OS
- **NE_Scan Engineering Toolkit** (`ne_toolkit/` & `toolkit_cli.py`) — ชุดเครื่องมือวิศวกรรมเครือข่ายแบบ Zero-dependency รวม **SNMPv1/v2c/v3 + Offline MIB DB** (`20` โมดูล / `318` OIDs), **Switch Port Mapper** (รองรับ Cisco `@vlan`), **Router Subnet List**, **DNS Structure / Audit / WHOIS**, **SQLite IPAM** (`data/ne_scan.sqlite`), **Syslog / SNMP Trap / NetFlow v5** collectors, **TFTP Server**, **Config Diff / Archive**, **Wake-on-LAN**, **Cisco Type-7**, **All-OS Ping RTT/Jitter & Traceroute** พร้อมกราฟ SVG ใน Native Desktop App

<details>
<summary>📋 ตารางเครื่องมือทั้งหมดใน <code>main-all-os/</code> (กดเพื่อขยายดูรายการ 1–F และ U)</summary>

| # | เครื่องมือ | ไฟล์ (`main-all-os/`) | ความสามารถ |
|---|---|---|---|
| — | 🖥️ Native Desktop App | `ne_scan_desktop.py` / `ne_desktop/` | แอพ Standalone Native (PySide6 / Qt 6, System/Dark/Light, System Tray, 12 หน้าเทียบเท่า CLI) |
| 1 | 🌐 Network Scanner | `network_scanner.py` | ค้นหา IP / MAC / Vendor / Device Type / OS |
| 2 | 🔍 Port Scanner | `port_scanner.py` | สแกน TCP & UDP + Service / Banner (`Proxmox`, `Ollama`, `Tailscale`, `WireGuard`) |
| 3 | 🛡️ Vulnerability Scan | `vuln_scanner.py` | Default Creds, Headers, SSL/TLS, RTSP, CVEs |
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
| E | 🔎 IP/MAC/Subnet Lookup | `lookup_tool.py` | ฐานข้อมูลกลาง `mac_ip_db.py` (2,070 OUI / 69 vendors, `--update-oui`) |
| F | 🔒 Security Monitor | `security_monitor.py` | ตรวจ Webcam/Mic & Failed Logon (Windows) |
| T | 🧰 NE Engineering Kit | `toolkit_cli.py` / `ne_toolkit/` | SNMP/MIB, Switch Map (`@vlan`), Subnet List, DNS/WHOIS, IPAM (SQLite), Syslog/Trap/NetFlow, TFTP, Config Diff, WoL, Type-7, Ping/Trace |
| U | 🔄 App Updater | `updater.py` | ตรวจสอบและอัปเดตแอปผ่าน Git/GitHub (`--check` / `--apply` / `--status` / `--channel`) |

</details>

<a id="get-it"></a>

## ติดตั้งและเริ่มต้นใช้งาน (Get it)

### รันจากซอร์สโค้ด (ทุก OS — ไม่ต้องลงแพ็กเกจเพิ่ม)

| ระบบปฏิบัติการ | คู่มือ | วิธีเปิดใช้งาน |
| --- | --- | --- |
| **macOS** | [mac-os/README.md](mac-os/README.md) | `python3 packaging/macos/build_mac_app.py` → เปิด `mac-os/NE_Scan.app` หรือรัน `./mac-os/install_mac.sh` |
| **Windows 10/11** | [windows/README.md](windows/README.md) | ดับเบิลคลิก `windows\launch_windows.bat` หรือ `windows\launch_gui_windows.vbs` (รัน `install_windows.ps1` เพื่อสร้าง shortcut) |
| **Linux** | [main-all-os/README.md](main-all-os/README.md) | `./main-all-os/launchers/launch_linux.sh` หรือ `python3 main-all-os/app_launcher.py` |
| **CLI ทุก OS** | [main-all-os/docs/USER_GUIDE.md](main-all-os/docs/USER_GUIDE.md) | `python3 main-all-os/main.py` หรือ `python3 main-all-os/app_launcher.py --cli` |

### หรือดาวน์โหลดไฟล์สำเร็จรูป (`.dmg` / `.exe`)

ดาวน์โหลดได้จาก [GitHub Releases](https://github.com/themoon-789/NE-Scan-Tools/releases) และตรวจค่าแฮชเทียบกับ `SHA256SUMS.txt` ก่อนรันทุกครั้ง:

| แพลตฟอร์ม | ไฟล์ติดตั้ง | วิธีใช้งาน |
| --- | --- | --- |
| **macOS** | `NE_Scan_v<ver>.dmg` | เปิด `.dmg` แล้วลาก **`NE_Scan.app`** (หรือ **`NE_Scan BETA.app`**) ไปวางใน `/Applications` |
| **Windows 10/11** | `NE_Scan_v<ver>.exe` | ดับเบิลคลิกเปิด Native Desktop App ทันที หรือรันผ่าน PowerShell ด้วย `--cli` / `--version` |
| **Homebrew (Template)** | [packaging/homebrew/ne-scan-tools.rb](packaging/homebrew/ne-scan-tools.rb) | `brew tap themoon-789/tap && brew install ne-scan-tools` (สำหรับรุ่น Stable) |

> ⚠️ **หมายเหตุไฟล์ยังไม่ได้ Code Sign**:
> บน **macOS** หาก Gatekeeper แจ้งเตือน ให้คลิกขวาที่แอป → **Open** → **Open** (หรือ System Settings → Privacy & Security → **Open Anyway** หรือรัน `xattr -cr "/Applications/NE_Scan.app"`) ส่วน **Windows SmartScreen** ให้กด **More info** → **Run anyway**

### ช่องรับอัปเดต: Stable vs Beta

| ช่อง (Channel) | ลักษณะ | เหมาะกับใคร |
| --- | --- | --- |
| **`stable`** *(ค่าเริ่มต้น)* | อัปเดตเฉพาะ Release ตัวจริง (`vX.Y.Z`) ข้าม tag `-beta.` ทั้งหมด | ผู้ใช้งานทั่วไปและระบบจริง |
| **`beta`** *(opt-in)* | รับ Pre-release ล่วงหน้า (`vX.Y.Z-beta.YYYYMMDDNN`) พร้อมป้าย **BETA** | ผู้ทดสอบฟีเจอร์ใหม่ก่อนออก Stable |

สลับผ่าน CLI ด้วย `python3 main-all-os/updater.py --channel beta --check` (ดูสถานะ `--status`, กลับ `stable` ด้วย `--channel stable`) หรือกดสลับในหน้า Dashboard ของ Native Desktop App

## Database Sources & Reference Registry (December 2026)

ฐานข้อมูลทั้งหมดใน NE_Scan อัปเดตล่าสุดเมื่อ **December 2026 (`2026-12`)** และรวมศูนย์ไว้ใน `main-all-os/ne_sources.py`:

| Dataset / Module | Version Date | Upstream Reference Sources |
| --- | --- | --- |
| **MAC / OUI & IP Intelligence** (`mac_ip_db.py`) | `2026-12` (2,070 OUIs / 69 vendors) | `https://standards-oui.ieee.org/oui/oui.csv`, `https://api.macvendors.com/{mac}`, IANA IPv4 & IPv6 Special-Purpose Registries (`iana-ipv4-special-registry-1.csv`, `iana-ipv6-special-registry-1.csv`) |
| **Vulnerability & CVE Signatures** (`vuln_scanner.py`) | `2026-12` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, `https://nvd.nist.gov/vuln/detail/` |
| **Service & Port Registry** (`port_scanner.py`) | `2026-12` (415 ports) | `https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv` |
| **Offline SNMP MIB DB** (`ne_toolkit/mibs.py`) | `2026-12` (20 modules / 318 OIDs) | IETF RFC & Cisco Enterprise MIB Specifications |
| **App Update & Network Intel** (`updater.py`, `network_mapper.py`) | Live HTTPS (Strict TLS) | `https://api.github.com/repos/themoon-789/NE-Scan-Tools/releases?per_page=5`, `https://api.github.com/repos/themoon-789/NE-Scan-Tools/commits/main`, `https://github.com/themoon-789/NE-Scan-Tools/releases`, `https://ipinfo.io/json`, `https://api.ipify.org` |

ตรวจสอบความพร้อมใช้งานของเซิร์ฟเวอร์ฐานข้อมูลและ Update Servers ได้ตลอดเวลา:

```sh
python3 main-all-os/ne_sources.py --check
```

### Optional Dependencies (เฉพาะเครื่องมือเสริมใน `extras/`)

Core ทั้งหมดทำงานได้ทันทีโดยไม่ต้องติดตั้ง package เพิ่ม — หากใช้งาน Cisco IOS Toolkit หรือ SCP/SFTP Server ให้ติดตั้งเพิ่มเติม:

```sh
pip install -r main-all-os/extras/CiscoIOS_v0.6/requirements.txt
pip install -r main-all-os/extras/siraspaces/requirements.txt
```

### โครงสร้างโฟลเดอร์ & การทดสอบ

```text
NE_Scan/
├── README.md          ← หน้าหลักนี้ (ภาพรวมและทางลัดทุก OS)
├── docs/pictures/     ← ภาพกราฟิก SVG และภาพหน้าจอ PNG จากแอปจริง
├── main-all-os/       ← โค้ดหลัก All-OS ครบชุด (CLI, Native Desktop App, `ne_toolkit/`, `ne_version.py`, DB, `ne_sources.py`, Cisco/SCP, Tests, Docs)
├── mac-os/            ← ตัวเปิดและสคริปต์ติดตั้งสำหรับ macOS (.command, install_mac.sh, update_mac.sh)
├── windows/           ← ตัวเปิดและสคริปต์ติดตั้งสำหรับ Windows 10/11 (.bat, .vbs, install_windows.ps1)
├── packaging/         ← สคริปต์สร้างตัวติดตั้งและแพ็กเกจ (macos/build_mac_app.py, windows/build_win_exe.py, homebrew/)
└── scripts/           ← เครื่องมือ release / dev automation (bump_version.py)
```

<details>
<summary>🧪 คำสั่งทดสอบ (Mocked Unit Tests &amp; Coverage) และจัดการเวอร์ชัน (Developer)</summary>

```sh
# รันชุดทดสอบทั้งหมด (ใช้ mock ไม่มีการสแกนเครือข่ายจริง)
cd main-all-os
python3 -W error::ResourceWarning -m unittest discover -s tests -p "test_*.py" -v
python3 tests/verify_coverage.py
```

สำหรับผู้พัฒนา — แหล่งความจริงเดียวของเวอร์ชันอยู่ใน [main-all-os/ne_version.py](main-all-os/ne_version.py) ห้ามแก้เลขเวอร์ชันในไฟล์อื่นด้วยมือ ให้ใช้ [scripts/bump_version.py](scripts/bump_version.py):

```sh
python3 scripts/bump_version.py 2.7.0-beta.2026123001   # สำหรับ beta
python3 scripts/bump_version.py 2.7.0                   # สำหรับ stable
python3 scripts/bump_version.py --check                 # ตรวจความตรงกันทุกไฟล์
```

</details>

<a id="docs"></a>

## เอกสารเพิ่มเติม

[User Guide](main-all-os/docs/USER_GUIDE.md) &nbsp;&nbsp;
[Update Guide](main-all-os/docs/UPDATE_GUIDE.md) &nbsp;&nbsp;
[SDLC Architecture](main-all-os/docs/SDLC_ARCHITECTURE.md) &nbsp;&nbsp;
[Roadmap v3.0](main-all-os/docs/ROADMAP_v3.md) &nbsp;&nbsp;
[Changelog](CHANGELOG.md) &nbsp;&nbsp;
[Security Policy](SECURITY.md) &nbsp;&nbsp;
[Contributing](CONTRIBUTING.md)

## ฟรีก็คือฟรี (MIT License)

เผยแพร่ภายใต้สัญญาอนุญาต [MIT License](LICENSE) — ครบทุกฟีเจอร์ ใช้ได้ทั้งส่วนตัวและทีม ไร้ค่าใช้จ่ายแอบแฝง

<p align="center">
  <br>
  <img src="docs/pictures/infinity-mark.svg" width="120" alt="NE_Scan Infinity emblem">
  <br>
  ∞ NE_Scan — Endless visibility across every host on your network
</p>
