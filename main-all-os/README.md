# NE_Scan – All-OS Network Security Toolkit (v2.7.3)

> ⚠️ **สำหรับการใช้งานที่ได้รับอนุญาตเท่านั้น** — ใช้งานเฉพาะบนเครือข่ายของคุณเอง หรือเครือข่ายที่คุณได้รับอนุญาตเป็นลายลักษณ์อักษรในการตรวจสอบเท่านั้น

ชุดเครื่องมือ **All-OS (macOS `.app`/`.dmg` · Windows `.exe`/`.bat` · Linux)** ภาษา **Python** ที่มาพร้อม **Standalone Native Desktop App (`ne_scan_desktop.py` / PySide6 Qt 6 — ไม่มี HTTP Server และไม่เปิด Browser)** และ **Interactive CLI (`main.py`, Zero External Core Dependencies)** ครบทุกฟังก์ชัน: Host Discovery, Port Scan, Vulnerability Assessment, Broadcast Storm Monitor, Network Topology Map, IP/MAC/Subnet Lookup, NE Engineering Toolkit (`ne_toolkit/`) และชุดเครื่องมือเสริม Cisco IOS + SCP/SFTP Server

📘 **คู่มือการใช้งานฉบับเต็ม:** [docs/USER_GUIDE.md](docs/USER_GUIDE.md) — ผลลัพธ์ทั้งหมดถูกบันทึกที่ `output/`, ไฟล์ input วางที่ `data/`
🔄 **การอัปเดต & Channel (Stable/Beta):** [docs/UPDATE_GUIDE.md](docs/UPDATE_GUIDE.md)
🚀 **แผนพัฒนาเวอร์ชันถัดไป (v3.0):** [docs/ROADMAP_v3.md](docs/ROADMAP_v3.md)

---

### 🖥️ การติดตั้งและเปิดใช้งาน (All-OS Edition)

| ระบบปฏิบัติการ | วิธีติดตั้ง / เปิดใช้งาน |
|---|---|
| **macOS (`.dmg` Release)** | เปิด `NE_Scan_v<ver>.dmg` แล้วลาก `NE_Scan.app` (หรือ `NE_Scan BETA.app`) ลง `/Applications` |
| **macOS (จากซอร์ส)** | รัน `python3 ../packaging/macos/build_mac_app.py` (หรือ `--dmg`) → ดับเบิลคลิก `../mac-os/NE_Scan.app` หรือ `./../mac-os/install_mac.sh` |
| **macOS (Terminal CLI)** | ดับเบิลคลิก **`../mac-os/NE_Scan_Terminal.command`** หรือรัน `python3 app_launcher.py --cli` |
| **Windows 10/11 (`.exe` Release)** | ดาวน์โหลด `NE_Scan_v<ver>.exe` จาก GitHub Releases แล้วเปิดใช้งานได้ทันที (รองรับ `--cli` / `--version`) |
| **Windows 10/11 (จากซอร์ส)** | ดับเบิลคลิก **`../windows/launch_windows.bat`** หรือ **`../windows/launch_gui_windows.vbs`** |
| **Linux** | รัน `./launchers/launch_linux.sh` หรือ `./launchers/install_linux.sh` เพื่อสร้างเมนูแอป |

> หากติดตั้ง `NE_Scan.app` ไว้ใน `/Applications` ผลลัพธ์ทั้งหมดจะถูกบันทึกอัตโนมัติที่ `~/Documents/NE_Scan/output/` (กำหนดผ่าน `NE_SCAN_HOME`)

> ⚠️ **Unsigned Binary Notice (`.dmg` / `.exe`)**: ตรวจค่า SHA-256 กับ `SHA256SUMS.txt` ก่อนเปิดเสมอ — บน macOS ใช้ *คลิกขวา → Open* (หรือ `xattr -cr`) และบน Windows คลิก *More info → Run anyway*

### 🔄 ช่องรับอัปเดต (Stable vs Beta) และจัดการเวอร์ชัน

- **`stable`** *(ค่าเริ่มต้น)*: รับเฉพาะ Release ตัวจริง ข้าม tag `-beta.` ทั้งหมด
- **`beta`** *(opt-in)*: รับ Pre-release `vX.Y.Z-beta.YYYYMMDDNN` พร้อมแสดงป้าย **BETA** ใน Native Desktop App, เมนู CLI, `--status` และชื่อแอป
- **สลับช่องอัปเดต**: รัน `python3 updater.py --channel beta --check` (หรือ `--channel stable`) หรือสลับใน Native Desktop App (ต้องกดยืนยันก่อนเข้าสู่ Beta)
- **สำหรับผู้พัฒนา**: **ห้ามแก้เลขเวอร์ชันด้วยมือ** — ใช้ `python3 ../scripts/bump_version.py <version>` ที่ root และรัน `python3 ../scripts/verify_and_pack.py` เพื่อทดสอบ 100% + repack แอพก่อน commit เสมอ (ดู [ne_version.py](ne_version.py))

---

### 🌟 ฟีเจอร์ใหม่และจุดเด่น (DB 2026-12 · Standalone Native Desktop)

- 🗂️ **Unified MAC/OUI & IP Intelligence Database (`mac_ip_db.py`)**: ฐานข้อมูลกลางเดียว (**2,070 OUI prefixes / 69 vendors**, **23 IANA/RFC IP ranges**, **46 DNS/Cloud/Multicast service ranges**) รวม Hikvision/EZVIZ/HiLook/Dahua/Reolink, Cisco Meraki, Ubiquiti, MikroTik, Aruba/HPE, Fortinet, Palo Alto, Juniper, Ruijie, Synology, QNAP, Proxmox, Supermicro, Lenovo, Raspberry Pi, Espressif, Tuya, Shelly, Starlink, Brother, Canon และ Epson พร้อมตรวจจับ **Private/Randomized MAC (LAA)**, **IPv4/IPv6 IANA/RFC Ranges**, **DNS/Cloud/Multicast Services** และรองรับอัปเดต IEEE OUI Cache ด้วย `--update-oui`
- 🔎 **IP / MAC / Subnet Lookup & Threat Intelligence (`lookup_tool.py`, `ne_intel.py`, เมนู `[E]`)**: ค้นหา IP/CIDR/MAC (รองรับ Cisco dot `0050.56ab.cdef`), คำนวณ Subnet พร้อม **Cisco Wildcard Mask**, ค้นหา OUI ตามชื่อ Vendor, ตรวจข้อมูล IPinfo (4 CSV + Live) & VirusTotal v3 แบบ opt-in และเช็คสถิติฐานข้อมูล
- 🖥️ **Standalone Native Desktop App (`ne_scan_desktop.py` / `ne_desktop/`, PySide6 Qt 6)**: หน้าจอ Native GUI พร้อม Dashboard, Enriched IP/MAC Lookup, Native `QGraphicsView` Topology Map, Port Scanner + Pure-Python PDF Exporter (`ne_pdf.py`) โดยไม่เปิด HTTP Port หรือ Browser
- 🛡️ **Updated Vulnerability, Port & Source Registries**: ฐานข้อมูลช่องโหว่ **31 CVEs ใน 8 หมวด** (`vuln_scanner.py`: Hikvision, Dahua, Cisco IOS XE/ISE/ASA, Fortinet, Palo Alto PAN-OS, Ivanti, NAS, Generic/OpenSSH/Tomcat/Apache), พอร์ตบริการ **415 พอร์ต** (`port_scanner.py`: `Proxmox-VE 8006`, `OpenTelemetry 4317/4318`, `Ollama-LLM 11434`, `Tailscale 41641`, `WireGuard 51820`), และทะเบียนแหล่งข้อมูลกลาง **17 endpoints** (`ne_sources.py --check`, Strict TLS `ne_tls.py`)
- 🐛 **Bug Fixes**: แก้บั๊ก `import json` ที่หายไปใน `bcast_simple.py` (บน Windows) และแก้ typo `\bllpd\b` → `\blldp\b` ใน `broadcast_monitor.py`
- 💻 **Cross-Platform Supported (macOS & Windows 11 & Linux)**: รองรับการทำงานเต็มรูปแบบทั้งบน **macOS** และ **Windows 11** รวมถึง Linux พร้อมระบบจัดการคำสั่ง ARP/Ping และ ANSI Colors บน Windows Console อัตโนมัติ
- 🔍 **Multi-stage Host Discovery Engine**: ระบบค้นหาอุปกรณ์ 3 ชั้น (ICMP Ping → TCP Port Probe (80,443,554,8000,37777,8080,445,22,139) → ARP Table Lookup) ตรวจพบอุปกรณ์และกล้อง IP Camera ได้แม่นยำ แม้เปิด Firewall บล็อก ICMP Ping
- 🏷️ **Windows Version Detection**: ตรวจสอบและระบุรายละเอียดเวอร์ชันระบบปฏิบัติการ **Windows Version & Build Number** ทั้งแบบ Local Audit และสแกนค้นหาผ่านเครือข่าย (เช่น Windows 10/11, Windows Server 2019/2022, Windows 7/8 ฯลฯ)
- 🗺️ **Network Topology Mapper (`network_mapper.py`)**: สแกนเครือข่ายและสร้างแผนผัง Network Topology อัตโนมัติ พร้อมตรวจสอบ **Public IP / ISP / Location** และ **Gateway** แสดงผลทั้ง **Terminal ASCII/Unicode Tree**, **Interactive HTML5/SVG Network Map** (รองรับ Layout แบบ Tree / Radial / Cluster, Zoom/Pan/Drag, Search, Node Inspector และ Export SVG/PNG/Mermaid แบบ Offline 100%, ปิดตรวจ Public IP ได้ด้วย `--no-public-ip`) และสามารถนำเข้าไฟล์ผลสแกนเดิม (`.csv` / `.json`) มาวาดแผนผังได้ทันที

---

## 🛠️ รายการเครื่องมือในชุด (Tools Included)

| # | เครื่องมือ (Tool) | ไฟล์สคริปต์ (Script) | คำอธิบาย (Description) |
|---|---|---|---|
| 1 | 🌐 Network Scanner | `network_scanner.py` | ค้นหาอุปกรณ์ออนไลน์ใน Subnet — IP, MAC Address, Vendor (OUI), Hostname, Windows/Linux OS |
| 2 | 🔍 Port Scanner | `port_scanner.py` | สแกน TCP & UDP Ports แบบ Multi-threaded พร้อมตรวจจับบริการ (Service Detection) และ Banner Grabbing |
| 3 | 🛡️ Vulnerability Scanner | `vuln_scanner.py` | ตรวจช่องโหว่พื้นฐาน — Default Passwords (กล้อง/Router), HTTP Security Headers, SSL/TLS, RTSP Auth Bypass, CVE Hints, SNMP |
| 4 | 🛜 Network Device Audit | `net_device_audit.py` | ประเมินความปลอดภัย Router / Switch / Firewall — Management Services, Telnet, SNMP Community |
| 5 | 🪟 Windows Audit | `windows_audit.py` | ประเมินความปลอดภัย Windows Security Hardening — OS Version & Build, SMBv1, Firewall, UAC, RDP NLA, Windows Defender |
| 6 | ⚡ Quick Full Scan | *(อยู่ใน main.py)* | สแกน Port + Vulnerability สำหรับ IP เป้าหมายเดียวแบบรวดเร็ว |
| 7 | 📊 Subnet Full Scan | *(อยู่ใน main.py)* | สแกนค้นหาทุกอุปกรณ์ใน Subnet แล้วทำการตรวจช่องโหว่แบบละเอียดรายเครื่อง |
| 8 | 🔭 Continuous Monitor | `monitor.py` | เฝ้าระวังเครือข่ายแบบ Real-time — แจ้งเตือนเมื่อมีอุปกรณ์ใหม่เข้ามา หรืออุปกรณ์เดิมหลุดจากระบบ |
| 9 | 📄 HTML Report Generator | `report_generator.py` | แปลงไฟล์ JSON ผลลัพธ์จากการสแกนเป็นรายงาน HTML Dashboard สวยงามเปิดดูใน Browser ได้ทันที |
| A | 📡 Broadcast Monitor (Easy) | `bcast_simple.py` | ตรวจจับ Broadcast Storm แบบ Interactive — แสดง pps แบบ Real-time, Top Talkers, MAC/Vendor/Device Type/Port/Service |
| A | 📡 Broadcast Monitor (Advanced) | `broadcast_monitor.py` | ตรวจจับ Broadcast Storm แบบ CLI Flags (`--interface`, `--threshold`, `--list-interfaces`) |
| B | 🗺️ Network Topology Mapper | `network_mapper.py` | สแกนและสร้างแผนผังเครือข่ายอัตโนมัติ (ASCII Tree, Interactive HTML5/SVG Map, Mermaid Diagram, รองรับนำเข้า CSV/JSON) |
| C | 🖧 Cisco IOS Toolkit | `extras/CiscoIOS_v0.6/main.py` | จัดการอุปกรณ์ Cisco IOS/IOS-XE (Baseline, Software Maintenance, Configuration, File Utilities, Monitoring) |
| D | 📦 SCP/SFTP Server (`siraspaces`) | `extras/siraspaces/scp_server.py` | เซิร์ฟเวอร์ SCP/SFTP ที่รองรับ Cisco IOS/IOS-XE/NX-OS (`copy scp://...` และ `sftp://...`) |
| E | 🔎 IP/MAC Lookup | `lookup_tool.py` | ค้นหาข้อมูล IPv4/IPv6 (RFC/DNS/Cloud/Multicast), วิเคราะห์ MAC/OUI, คำนวณ Subnet (+ Cisco Wildcard) และอัปเดต IEEE OUI Cache |
| F | 🔒 Security Monitor | `security_monitor.py` | ตรวจสอบการเข้าถึง Webcam/Microphone และ Failed Logon Events (Event ID 4625) บน Windows |
| U | 🔄 App Updater | `updater.py` | ตรวจสอบและอัปเดตเวอร์ชันผ่าน Git/GitHub (`--check` / `--apply` / `--status`) |

---

## 📋 ความต้องการของระบบ (Requirements)

### ภาษาและสภาพแวดล้อม
- **Python 3.8 ขึ้นไป** (รองรับทั้ง macOS, Windows 11, Linux)
- **Core `NE_Scan` & `main.py` ใช้ Standard Library 100% (Zero External Dependencies)** — สามารถใช้งานสคริปต์หลักทั้งหมด (`main.py` และสคริปต์ 12 ไฟล์ที่ root) ได้ทันทีโดยไม่ต้องติดตั้ง Python Package เพิ่มเติม
- **Optional Dependencies (เฉพาะเครื่องมือเสริมใน `extras/`)**: โมดูลเสริมถูกออกแบบให้โหลดแบบ Lazy/Optional และแจ้งคำแนะนำการติดตั้งอย่างชัดเจนหากยังไม่ได้ติดตั้ง:
  ```bash
  # สำหรับ Cisco IOS Toolkit (paramiko, rich, pytimedinput, questionary, ping3)
  pip install -r extras/CiscoIOS_v0.6/requirements.txt

  # สำหรับ siraspaces SCP/SFTP Server (paramiko, scp)
  pip install -r extras/siraspaces/requirements.txt
  ```

### โครงสร้างโฟลเดอร์เครื่องมือเสริม (`extras/`)
- `extras/CiscoIOS_v0.6/` — ชุดเครื่องมือจัดการ Cisco IOS/IOS-XE (`main.py`, `functions/`, `utilities/`, `config/`, `information/`, `resources/`, `requirements.txt`)
- `extras/siraspaces/` — เซิร์ฟเวอร์ SCP/SFTP สำหรับโอนถ่ายไฟล์ Cisco (`scp_server.py`, `requirements.txt`, `start_scp_server.bat`)

### สิทธิ์ในการใช้งาน (Permissions)
| เครื่องมือ | สิทธิ์ที่ต้องการ |
|---|---|
| Network Scanner | ✅ ควรใช้ sudo / Administrator (เพื่อดึง ARP Table ได้แม่นยำ) |
| Port Scanner | ❌ ไม่จำเป็น |
| Vulnerability Scanner | ❌ ไม่จำเป็น |
| Network Device Audit | ❌ ไม่จำเป็น |
| Windows Audit | ✅ ควรใช้ Administrator (สำหรับรันบน Windows) |
| Continuous Monitor | ❌ ไม่จำเป็น |
| Broadcast Monitor | ✅ ต้องการ sudo / Administrator (สำหรับดึง Packet Header) |
| Network Topology Mapper | ✅ แนะนำ sudo / Administrator (เพื่อดึง MAC/ARP ได้ครบถ้วน) |
| HTML Report | ❌ ไม่จำเป็น |
| Cisco IOS Toolkit (`[C]`) | ❌ ไม่จำเป็น (ต้องการ `extras/CiscoIOS_v0.6/requirements.txt`) |
| SCP/SFTP Server (`[D]`) | ✅ พอร์ต `< 1024` (เช่น 22) ต้องใช้ sudo/Administrator หรือใช้ `--port 2222` / `SIRASPACES_PORT=2222` |

---

## 🚀 เริ่มต้นใช้งาน (Quick Start)

### 1. ดาวน์โหลดโค้ด
```bash
git clone https://github.com/themoon-789/NE-Scan-Tools.git
cd NE-Scan-Tools
```

### 2. เรียกใช้งานเมนูหลัก (Interactive Mode)
```bash
# บน macOS / Linux
python3 main.py

# บน Windows 11
python main.py
```

---

## 🎮 โหมดการใช้งาน (Usage Modes)

### 1. Interactive Menu Mode
เมื่อรัน `python3 main.py` หน้าจอเมนูหลักจะแสดงขึ้นมาให้เลือกใช้งานง่าย:

```
  ┌──────────────────────────────────────────────────────────────┐
  │  [1] 🌐 Network Scanner  ── สแกนหาอุปกรณ์ในเครือข่าย        │
  │  [2] 🔍 Port Scanner     ── สแกน Port ที่เปิดอยู่            │
  │  [3] 🛡️  Vulnerability    ── สแกนช่องโหว่พื้นฐาน (กล้อง/HTTP) │
  │  [4] 🛜 Network Audit    ── ตรวจ Router/Switch/Firewall     │
  │  [5] 🪟 Windows Audit    ── ตรวจสอบความปลอดภัย Windows OS   │
  │  [6] ⚡ Quick Full Scan  ── สแกน Host เดียว (Network+Port+Vuln)│
  │  [7] 📊 Subnet Full Scan ── สแกนทั้ง Subnet แบบละเอียด        │
  │  [8] 🔭 Network Monitor  ── เฝ้าระวังอุปกรณ์เข้า-ออก LAN    │
  │  [9] 📄 Report Generator ── แปลงผลสแกน JSON เป็น HTML Report  │
  │  [A] 📡 Broadcast Storm  ── ตรวจจับ Broadcast Traffic       │
  │  [B] 🗺️  Network Map      ── สแกนและสร้างแผนผังเครือข่าย    │
  │  [C] 🖧  Cisco IOS Toolkit ── จัดการ Cisco IOS/IOS-XE      │
  │  [D] 📦 SCP/SFTP Server   ── เซิร์ฟเวอร์ SCP/SFTP (siraspaces)│
  │  [E] 🔎 IP/MAC Lookup     ── ค้นหา IP/CIDR/MAC/OUI & อัปเดต DB│
  │  [F] 🔒 Security Monitor  ── ตรวจ Webcam/Mic & Login Failed │
  │  [U] 🔄 App Updater       ── เช็ค/อัปเดตแอปผ่าน Git/GitHub  │
  │  [0] ❌ ออกจากโปรแกรม                                       │
  └──────────────────────────────────────────────────────────────┘
```

### 2. CLI Command Line Mode
สามารถสั่งงานตรงผ่าน Command Line ได้โดยไม่ต้องผ่านเมนู:

```bash
# สแกนอุปกรณ์ทั้งหมดใน Subnet
python3 main.py -t 192.168.1.0/24 -m net

# สแกน Port ของเครื่องเป้าหมาย
python3 main.py -t 192.168.1.1 -m port

# สแกนช่องโหว่ (Vulnerability Scan)
python3 main.py -t 192.168.1.1 -m vuln

# สแกน Full Scan (Port + Vuln)
python3 main.py -t 192.168.1.1 -m full

# ตรวจสอบความปลอดภัยของ Windows OS เครื่องนี้
python3 main.py -m win

# สแกนและสร้างแผนผังเครือข่าย (ASCII + Interactive HTML Map)
python3 main.py -t 192.168.1.0/24 -m map

# เปิดใช้งาน Cisco IOS/IOS-XE Toolkit
python3 main.py -m cisco

# เปิดใช้งาน SCP/SFTP Server (กำหนดพอร์ตและโฟลเดอร์ปลายทางได้)
python3 main.py -m scp-server -- --port 2222 --root ./files
SIRASPACES_PORT=2222 SIRASPACES_ROOT=./files python3 main.py -m scp-server

# ตรวจสอบเวอร์ชันโปรแกรมและฐานข้อมูล
python3 main.py --version

# ค้นหาข้อมูล IP / MAC / Subnet / อัปเดต IEEE OUI Cache
python3 main.py -m lookup -t 8.8.8.8
python3 lookup_tool.py 192.168.10.0/26
python3 lookup_tool.py BC:24:11:01:02:03
python3 main.py -m lookup -- --update-oui

# ตรวจสอบ Webcam/Mic & Failed Logon (Windows)
python3 main.py -m sec

# สแกนอุปกรณ์แบบ CLI พร้อมบันทึก CSV และสร้างแผนผังอัตโนมัติ
python3 network_scanner.py -t 192.168.1.0/24 -o scan.csv --map --no-open

# ใช้งาน Network Mapper โดยตรง (รองรับทั้งสแกนสดและนำเข้าไฟล์ .csv/.json)
python3 network_mapper.py -t 192.168.1.0/24
python3 network_mapper.py -t 192.168.1.0/24 --no-public-ip   # โหมด Offline ไม่เช็ค Public IP
python3 network_mapper.py -i hik.csv -o hik_map.html
```

**รายการโหมด `-m` ที่รองรับ:** `net` · `port` · `vuln` · `net-dev` · `win` · `sec` · `map` · `cisco` · `scp-server` · `lookup` · `toolkit` · `update` · `full`

### 🧰 NE_Scan Engineering Toolkit (`toolkit_cli.py` / `ne_toolkit/`)
รวมความสามารถ Pure Python ระดับวิศวกรรมเครือข่ายเพิ่มเติมโดยไม่พึ่ง external package:
- **SNMP & MIB**: Offline MIB Database (20 โมดูล / 318 OIDs), `mib-walk`, `snmp-browser` (Get/GetNext/Walk/Set + SNMPv3 CLI), `mib-scan`, `sysmib`, `snmp-sweep`, `switch-map` (รองรับ Cisco `@vlan`), `subnets`, `tcp-reset` (`TCP-MIB`), `proxy-ping`, `health` (CPU/RAM/Interfaces), `oid-graph`
- **DNS / WHOIS / IPAM**: `dns-whois`, `dns-struct`, `dns-audit` (SOA/NS/Glue/CNAME/MX/PTR), `ipam` (SQLite `data/ne_scan.sqlite` + VLSM/Binary/Hex ใน `lookup_tool.py`)
- **Operations & Monitoring**: `ping` (RTT/Jitter), `trace` (macOS/Linux/Windows), `avail` (ICMP/TCP/SNMP Uptime), `syslog` (UDP/TCP), `traps` / `send-trap`, `netflow` v5, `cfg-diff` / `cfg-edit`, `tftp`, `wol`, `type7`

```bash
python3 toolkit_cli.py health 127.0.0.1
python3 main.py -m toolkit -- mib-view sysDescr
```

---

## 📹 Vulnerability & Camera Scanner Details

โมดูล `vuln_scanner.py` ถูกออกแบบมาเน้นการตรวจสอบอุปกรณ์ IoT และกล้องวงจรปิด IP Camera (Hikvision, Dahua, Axis, Uniview ฯลฯ):

- **Default Credentials Check**: ตรวจสอบรหัสผ่านเริ่มต้นของ Hikvision, Dahua, Router, SSH, Web Admin
- **RTSP Auth Bypass Check**: ตรวจสอบว่า RTSP Stream (Port 554) สามารถเข้าดูภาพกล้องได้โดยไม่ต้องใส่รหัสผ่านหรือไม่
- **HTTP Security Headers**: ตรวจสอบการเปิดใช้ HSTS, X-Frame-Options, CSP, Clickjacking protection
- **SSL/TLS Weakness**: ตรวจสอบการใช้ Protocol เก่า (SSLv3, TLS 1.0, TLS 1.1) และ Weak Ciphers
- **Known CVE Checks**: ตรวจสอบช่องโหว่ Command Injection / Auth Bypass ที่รู้จัก เช่น CVE-2021-36260, CVE-2017-7921
- **SNMP Community String**: ตรวจสอบ community string ทั่วไป เช่น `public`, `private`, `admin`

```bash
# สแกนช่องโหว่กล้องวงจรปิดโดยเฉพาะ
python3 vuln_scanner.py -t 192.168.1.100 -m camera

# สแกนช่องโหว่ทั้งหมด
python3 vuln_scanner.py -t 192.168.1.100 -m all
```

---

## 📊 การสร้างรายงาน HTML Report

เมื่อทำการสแกนเสร็จ ผลลัพธ์สามารถบันทึกเป็นไฟล์ `.json` แล้วนำมาสร้างรายงาน HTML Dashboard สวยงามได้ทันที:

```bash
python3 report_generator.py -i vuln_report.json -o report.html
```

---

## 🔐 ความปลอดภัยของไฟล์สำคัญ (.gitignore) และชุดทดสอบ (Automated Tests)

### การป้องกันไฟล์ Sensitive ไม่ให้ถูก Commit
`.gitignore` กำหนดกฎยกเว้นไฟล์สำคัญและไฟล์ runtime โดยอัตโนมัติ ได้แก่ `credential.json`, `**/credential.json`, `**/api_keys.json`, `ipinfo_db/`, `*.pem`, `*.sqlite*`, `*.db`, `logs`, `logs/`, `session-logs/`, `baseline/`, `*.log`, `*.zip`

### การรันชุดทดสอบอัตโนมัติ (Mocked Unit Tests & Coverage Verification)
```bash
# รัน Unit Test ทั้งหมด (จำลองการทำงานทั้งหมด ไม่มีการสแกนหรือเชื่อมต่อไปยังเครือข่ายจริง)
QT_QPA_PLATFORM=offscreen python3 -m unittest discover -s tests -p "test_*.py" -v

# ตรวจสอบ Function Coverage 100% ของทุกฟังก์ชันและเมธอดในโค้ดเบส
QT_QPA_PLATFORM=offscreen python3 tests/verify_coverage.py
```

---

## 🔒 ข้อตกลงและข้อกำหนดทางกฎหมาย (Legal Disclaimer)

> ชุดเครื่องมือนี้จัดทำขึ้นเพื่อ **วัตถุประสงค์ด้านการศึกษา การป้องกันระบบ (Defensive Security) และการตรวจสอบระบบภายในเครือข่ายของตนเองเท่านั้น**
> - ห้ามนำไปใช้สแกนหรือโจมตีระบบผู้อื่นโดยไม่ได้รับอนุญาตเป็นลายลักษณ์อักษร
> - การสแกนเครือข่ายโดยไม่ได้รับอนุญาตอาจมีความผิดตามพระราชบัญญัติว่าด้วยการกระทำความผิดเกี่ยวกับคอมพิวเตอร์

---

## 📄 ใบอนุญาต (License)

ซอฟต์แวร์นี้เผยแพร่ภายใต้ **MIT License** ดูรายละเอียดเพิ่มเติมที่ [LICENSE](LICENSE)
