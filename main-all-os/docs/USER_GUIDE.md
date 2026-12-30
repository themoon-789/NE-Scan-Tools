# 📘 คู่มือการใช้งาน NE_Scan — All-OS Edition (v2.7.2)

> ⚠️ ใช้งานเฉพาะบนเครือข่ายของคุณเอง หรือเครือข่ายที่ได้รับอนุญาตเป็นลายลักษณ์อักษรเท่านั้น
> 🚀 ดูแผนพัฒนาเวอร์ชันถัดไปได้ที่ [ROADMAP_v3.md](ROADMAP_v3.md) · 🔄 วิธีอัปเดตแอปผ่าน Git/GitHub ดูที่ [UPDATE_GUIDE.md](UPDATE_GUIDE.md)

---

## 0. เปิดใช้งานแบบโปรแกรม (All-OS Launchers)

- **macOS (ดับเบิลคลิกได้ทันที)**:
  - `NE_Scan_v<ver>.dmg` (จาก GitHub Releases) — ลาก `NE_Scan.app` (หรือ `NE_Scan BETA.app`) ลง `/Applications`
  - `NE_Scan.app` — เปิด **Standalone Native Desktop App** (`PySide6 / Qt 6`, ไม่มี HTTP Server, ไม่เปิด Browser, ใช้งาน Offline 100%)
  - `NE_Scan_Terminal.command` — เปิดเมนู **Terminal CLI** (`main.py`)
  - `./mac-os/install_mac.sh` — ติดตั้ง `NE_Scan.app` ลง `/Applications` และสร้างคำสั่ง `~/.local/bin/ne-scan`
  - `python3 packaging/macos/build_mac_app.py --dmg` — สร้างไฟล์ติดตั้ง `.dmg`
- **Windows 10/11**:
  - `NE_Scan_v<ver>.exe` (จาก GitHub Releases) — ดับเบิลคลิกเปิด Native Desktop App (หรือรัน `--cli` ใน PowerShell)
  - `windows/launch_windows.bat` — เลือกเปิด Native Desktop App หรือ Terminal CLI
  - `windows/launch_gui_windows.vbs` — เปิด Native Desktop App โดยไม่เด้งหน้าต่าง CMD
- **Linux**:
  - `./main-all-os/launchers/launch_linux.sh` — เปิด Native Desktop App
  - `./main-all-os/launchers/install_linux.sh` — ติดตั้ง shortcut ลงเมนู Applications

> ดูวิธีสลับช่องรับอัปเดต `stable` / `beta` (`updater.py --channel beta`) และหมายเหตุไฟล์ unsigned ได้ที่ [UPDATE_GUIDE.md](UPDATE_GUIDE.md)

---

## 1. โครงสร้างโฟลเดอร์

```
NE_Scan/
├── app_launcher.py         ← ตัวเปิด Native Desktop App / CLI (--cli / --version)
├── ne_scan_desktop.py      ← Entry point ของ Standalone Native Desktop App (PySide6)
├── ne_desktop/             ← โมดูล UI Desktop (Theme, Widgets, Topology View, Probes)
├── main.py                 ← จุดเริ่มต้น CLI (เมนูรวมทุกเครื่องมือ)
├── toolkit_cli.py          ← CLI ของ NE Engineering Toolkit (ne_toolkit/)
├── ne_toolkit/             ← Pure-Python SNMP, MIB (20 modules / 318 OIDs), DNS/IPAM, NetFlow
├── *.py                    ← เครื่องมือแต่ละตัว (รันเดี่ยวได้)
├── mac_ip_db.py            ← ฐานข้อมูลกลาง MAC/OUI (2,070 OUIs / 69 vendors) & IP/CIDR
├── ne_intel.py             ← IPinfo (4 CSV + Live) & VirusTotal v3 Intel + Local API Vault
├── ne_pdf.py               ← Pure-Python Zero-Dep Port Scan PDF 1.4 Exporter
├── ne_sources.py           ← ทะเบียนแหล่งฐานข้อมูล (17 endpoints), Update Servers & Checker
├── ne_tls.py               ← Strict TLS / CA Bundle (certifi + SSL_CERT_FILE)
├── lookup_tool.py          ← เครื่องมือค้นหา IP/CIDR/MAC/Vendor & อัปเดต OUI
├── ne_paths.py             ← ตัวจัดการ path ของ input/output
├── data/                   ← วางไฟล์ input (CSV/JSON) และ oui_cache.json ที่นี่
├── output/                 ← ผลลัพธ์ทั้งหมดถูกบันทึกที่นี่อัตโนมัติ
├── extras/
│   ├── CiscoIOS_v0.6/      ← Cisco IOS/IOS-XE Toolkit
│   └── siraspaces/         ← SCP/SFTP Server สำหรับ Cisco
├── tests/                  ← ชุดทดสอบอัตโนมัติ (100% AST function coverage)
└── docs/
    ├── USER_GUIDE.md       ← คู่มือนี้
    ├── UPDATE_GUIDE.md     ← คู่มือการอัปเดต & Channel (Stable/Beta)
    └── ROADMAP_v3.md       ← แผนพัฒนา v3.0
```

**กฎเรื่องไฟล์**
- ถ้าตั้งชื่อไฟล์ผลลัพธ์แบบไม่มีโฟลเดอร์ เช่น `scan.csv` ไฟล์จะไปอยู่ที่ `output/scan.csv`
- ถ้าระบุ path เอง เช่น `reports/scan.csv` หรือ `/tmp/scan.csv` ระบบจะบันทึกตาม path นั้น
- เมนูเลือกไฟล์ (Report Generator, Topology Mapper) จะค้นหาไฟล์จากโฟลเดอร์ปัจจุบัน, `data/` และ `output/`

---

## 2. การติดตั้ง

| ส่วน | ต้องติดตั้งเพิ่ม |
|---|---|
| เครื่องมือหลัก (root `*.py`) | ไม่ต้อง — ใช้ Python 3.8+ อย่างเดียว |
| Cisco IOS Toolkit | `pip install -r extras/CiscoIOS_v0.6/requirements.txt` |
| SCP/SFTP Server | `pip install -r extras/siraspaces/requirements.txt` |

ถ้ายังไม่ได้ติดตั้งไลบรารีเสริม โปรแกรมจะแจ้งชื่อไลบรารีที่ขาดและคำสั่งติดตั้งให้ ไม่ crash

**สิทธิ์:** Network Scanner, Broadcast Monitor และ Topology Mapper ควรรันด้วย `sudo` (macOS/Linux) หรือ Administrator (Windows)

---

## 3. เริ่มใช้งาน — เมนูหลัก

```bash
python3 main.py          # เมนูแบบโต้ตอบ
sudo python3 main.py     # แนะนำ (อ่าน ARP/MAC ได้ครบ)
```

| ปุ่ม | เครื่องมือ | ใช้ทำอะไร |
|---|---|---|
| 1 | Network Scanner | หาอุปกรณ์ใน subnet (IP, MAC, Vendor, ประเภท) |
| 2 | Port Scanner | สแกนพอร์ตที่เปิด + banner |
| 3 | Vulnerability Scanner | ตรวจช่องโหว่ทั่วไปของเครื่องเป้าหมาย |
| 4 | Network Device Audit | ตรวจ Router/Switch/Firewall (Telnet, SNMP, Mgmt) |
| 5 | Windows Audit | ตรวจ hardening ของ Windows เครื่องที่รัน |
| 6 | Quick Full Scan | Port + Vuln ของ IP เดียว |
| 7 | Subnet Full Scan | หาอุปกรณ์ทั้ง subnet แล้วตรวจช่องโหว่ทีละเครื่อง |
| 8 | Continuous Monitor | เฝ้าดูอุปกรณ์เข้า/ออกแบบ real-time |
| 9 | HTML Report | แปลง JSON ผลสแกนเป็นรายงาน HTML |
| A | Broadcast Monitor | ตรวจ Broadcast Storm |
| B | Topology Mapper | สร้างแผนผังเครือข่าย (HTML/Mermaid/JSON) |
| C | Cisco IOS Toolkit | จัดการอุปกรณ์ Cisco ผ่าน SSH/Telnet |
| D | SCP/SFTP Server | เซิร์ฟเวอร์รับ/ส่งไฟล์กับ Cisco |
| E | IP/MAC Lookup | ค้นหา IP/CIDR/MAC/Vendor และอัปเดต IEEE OUI Cache |
| F | Security Monitor | ตรวจ Webcam/Mic และ Failed Logon (Windows) |
| U | App Updater | ตรวจสอบและอัปเดตแอปผ่าน Git/GitHub (`stable`/`beta`) |

### โหมด CLI (ไม่ผ่านเมนู)

```bash
python3 main.py --version                      # ดูเวอร์ชันโปรแกรมและฐานข้อมูล
python3 main.py -t 192.168.1.1                 # Port + Vuln (ค่าเริ่มต้น)
python3 main.py -t 192.168.1.0/24 -m net       # หาอุปกรณ์ใน subnet
python3 main.py -t 192.168.1.1 -m port         # สแกนพอร์ต
python3 main.py -t 192.168.1.1 -m vuln         # ตรวจช่องโหว่
python3 main.py -t 192.168.1.1 -m net-dev      # ตรวจอุปกรณ์เครือข่าย
python3 main.py -m win                         # ตรวจ Windows
python3 main.py -m sec                         # ตรวจ Webcam/Mic & Login Failed (Windows)
python3 main.py -t 192.168.1.0/24 -m map       # สร้างแผนผัง
python3 main.py -m cisco                       # เปิด Cisco Toolkit
python3 main.py -m scp-server -- --port 2222   # เปิด SCP server (ส่ง argument หลัง --)
python3 main.py -m lookup -t 8.8.8.8           # ค้นหา IP / CIDR / MAC / Vendor
python3 main.py -m lookup -- --update-oui      # อัปเดตฐานข้อมูล IEEE OUI Cache
```

---

## 4. ตัวอย่างการใช้งานแต่ละเครื่องมือ

### 4.1 Network Scanner
```bash
sudo python3 network_scanner.py                                        # เมนูโต้ตอบ
sudo python3 network_scanner.py -t 192.168.1.0/24 -o scan.csv --map    # สแกนตรง + บันทึก + วาดแผนผัง
```
ใส่ subnet เช่น `192.168.1.0/24` เมื่อสแกนเสร็จ บันทึกผลเป็น CSV/JSON ลง `output/` (พร้อมคอลัมน์ `OS`) และสร้างแผนผัง topology ต่อได้ทันที

### 4.6 IP / MAC / OUI / Subnet Lookup (`lookup_tool.py`, เมนู E)
```bash
python3 lookup_tool.py                     # โหมดโต้ตอบ (พิมพ์ stats / update / q)
python3 lookup_tool.py 8.8.8.8             # ตรวจประเภท IP + บริการ DNS/Cloud/Multicast
python3 lookup_tool.py 100.64.1.5          # ตรวจ CGNAT / Tailscale (RFC 6598)
python3 lookup_tool.py 192.168.10.0/26     # คำนวณ Subnet + Cisco Wildcard Mask
python3 lookup_tool.py BC:24:11:01:02:03   # วิเคราะห์ MAC / Vendor / รูปแบบ Cisco
python3 lookup_tool.py 0050.56ab.cdef      # รองรับรูปแบบ Cisco dotted
python3 lookup_tool.py ubiquiti            # ค้นหา OUI prefix จากชื่อผู้ผลิต
python3 lookup_tool.py --stats             # ดูสถิติฐานข้อมูล OUI/IP
python3 lookup_tool.py --update-oui        # ดาวน์โหลด IEEE OUI CSV Cache ลง data/oui_cache.json
```

### 4.7 Security Monitor (`security_monitor.py`, เมนู F)
```bash
python3 security_monitor.py
```
สำหรับ Windows — ตรวจแอปที่กำลังเปิดใช้ Webcam/Microphone และตรวจ Failed Logon (Event ID 4625)

### 4.2 Port Scanner
```bash
python3 port_scanner.py -t 192.168.1.1 -p 1-1024
python3 port_scanner.py -t 192.168.1.1 -p 1-65535 -o scan.csv   # → output/scan.csv
```

### 4.3 Topology Mapper
```bash
sudo python3 network_mapper.py -t 192.168.1.0/24
python3 network_mapper.py -i data/hik.csv --no-public-ip        # จากไฟล์เดิม (offline)
python3 network_mapper.py -i data/hik.csv --mermaid map.mmd     # + Mermaid diagram
```
ผลลัพธ์คือไฟล์ `output/network_map_<เวลา>.html` เปิดใน browser แล้วลาก ซูม และ export ได้ ถ้าไม่ต้องการให้เปิด browser เอง ให้ใส่ `--no-open`

### 4.4 HTML Report
```bash
python3 report_generator.py                         # เลือกไฟล์ JSON จากรายการ
python3 report_generator.py -i output/subnet_scan_xxx.json
```

### 4.5 Continuous Monitor
```bash
python3 monitor.py
```
ไฟล์ baseline ชื่อ `monitor_baseline.json` อยู่ที่ root และบันทึก event ลง `output/monitor_events_*.json`

---

## 5. Cisco IOS Toolkit (เมนู C)

### เตรียมก่อนใช้
1. ติดตั้งไลบรารี: `pip install -r extras/CiscoIOS_v0.6/requirements.txt`
2. ใส่ IP อุปกรณ์ใน `extras/CiscoIOS_v0.6/resources/devices_ip.txt` บรรทัดละ 1 IP บรรทัดที่ขึ้นต้นด้วย `#` หรือ `!` จะถูกข้าม
3. ใส่ username/password และ enable ใน `extras/CiscoIOS_v0.6/information/credential.json`
4. ถ้าต้องปรับ port หรือ timeout ของ SSH ให้แก้ `extras/CiscoIOS_v0.6/config/configSSH.json`

### เมนูหลักของ Toolkit
| เมนู | ฟังก์ชัน |
|---|---|
| 1 Devices | ดู Software/Bootvar, License, Stack/Inventory, Storage, image ใน flash |
| 2 Configuration | Collect Baseline, Export Config, ดู ACL/SNMP Community, Deploy, Reset Interfaces, Reload |
| 3 Software Maintenance | Install & Activate, Install, Activate, Commit, ลบ software ที่ไม่ใช้ |
| 4 File Utilities | Upload file/image, Delete file, ตรวจ MD5 |
| 5 Monitoring | ตรวจ ICMP / SSH / Telnet / ทั้งหมด |
| 6 Support Utilities | Spanning-tree, Routing, Top3 CPU, BUM interface, Tech-Support |
| 7 Setting | จำนวน sessions (threads), ตั้งค่า SSH/Telnet |

> [!CAUTION]
> เมนู Deploy, Reload, Reset Interfaces และ Software Maintenance มีผลกับอุปกรณ์จริง ควรทดลองกับอุปกรณ์ในแล็บก่อน

---

## 6. SCP/SFTP Server (เมนู D)

ใช้เป็นเซิร์ฟเวอร์ไฟล์ให้อุปกรณ์ Cisco `copy` image หรือ config มาเก็บ หรือดึงไฟล์ออกไป

```bash
pip install -r extras/siraspaces/requirements.txt
python3 extras/siraspaces/scp_server.py --port 2222 --root ./files --user cisco --password 'P@ss'
# หรือผ่านเมนูหลัก
python3 main.py -m scp-server -- --port 2222
```

| ตัวเลือก | ค่าเริ่มต้น |
|---|---|
| `--host` | ทุก interface |
| `--port` / env `SIRASPACES_PORT` | 22 (ถ้าต่ำกว่า 1024 ต้องใช้ sudo) |
| `--root` / env `SIRASPACES_ROOT` | `extras/siraspaces/files` |
| `--user`, `--password` | ข้อมูลเข้าใช้งาน SSH |
| `--key` | host key จะถูกสร้างให้อัตโนมัติถ้ายังไม่มี |
| `--log` | ไฟล์ log |

ฝั่ง Cisco:
```
copy scp://cisco@<server-ip>/image.bin flash:
```
ถ้าใช้ port อื่นที่ไม่ใช่ 22 ต้องตั้งค่าให้ตรงกับฝั่ง Cisco ด้วย

---

## 7. Database Sources & Reference Registry (December 2026)

ฐานข้อมูลทั้งหมดใน NE_Scan อัปเดตล่าสุดเมื่อ **December 2026 (`2026-12`)** และรวมศูนย์ URL แหล่งข้อมูลไว้ใน `main-all-os/ne_sources.py`:

| Dataset / Module | อัปเดตล่าสุด | Upstream Reference Sources |
|---|---|---|
| **MAC / OUI & IP Intelligence** (`mac_ip_db.py`) | `2026-12` (2,070 OUIs / 69 vendors, 23 RFC ranges, 46 service ranges) | `https://standards-oui.ieee.org/oui/oui.csv` · `https://api.macvendors.com/{mac}` · `https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv` · `https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv` |
| **IPinfo Sample Datasets** (`ne_intel.py`) | Live Download (`data/ipinfo_db/`, gitignored) | `https://ipinfo.io/data/sample/ipinfo_location.csv` · `https://ipinfo.io/data/sample/ipinfo_asn.csv` · `https://ipinfo.io/data/sample/ipinfo_privacy.csv` · `https://ipinfo.io/data/sample/company.csv` |
| **VirusTotal & IPinfo Live APIs** (`ne_intel.py`) | Opt-in Live HTTPS (Strict TLS) | `https://ipinfo.io/{ip}/json` · `https://www.virustotal.com/api/v3/ip_addresses/{ip}` *(ตั้งค่า key เฉพาะในเครื่องผ่านปุ่ม `API Keys`, `data/api_keys.json` chmod `0600` หรือ env `NE_SCAN_IPINFO_TOKEN` / `NE_SCAN_VT_API_KEY` — ห้าม commit ขึ้น Git)* |
| **Vulnerability & CVE Signatures** (`vuln_scanner.py`) | `2026-12` (31 CVEs / 8 categories) | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` · `https://nvd.nist.gov/vuln/detail/` |
| **Service & Port Registry** (`port_scanner.py`) | `2026-12` (415 service ports) | `https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv` |
| **Offline SNMP MIB Database** (`ne_toolkit/mibs.py`) | `2026-12` (20 modules / 318 OIDs) | IETF RFC MIB-II / IF-MIB / IP-MIB / BRIDGE-MIB / Cisco Enterprise MIBs |
| **App Update & Public IP Intel** (`updater.py`, `network_mapper.py`) | Live HTTPS (Strict TLS) | `https://api.github.com/repos/themoon-789/NE-Scan-Tools/releases?per_page=5` · `https://api.github.com/repos/themoon-789/NE-Scan-Tools/commits/main` · `https://github.com/themoon-789/NE-Scan-Tools/releases` · `https://ipinfo.io/json` · `https://api.ipify.org` |

### ตรวจสอบความพร้อมใช้งานของเซิร์ฟเวอร์ฐานข้อมูลและ Update Servers

```bash
python3 main-all-os/ne_sources.py --check
python3 main-all-os/ne_sources.py --check --category database
python3 main-all-os/ne_sources.py --check --allow-rate-limit --json
```

---

## 8. การทดสอบ

```bash
QT_QPA_PLATFORM=offscreen python3 -m unittest discover -s tests -p "test_*.py" -v   # 185+ tests
QT_QPA_PLATFORM=offscreen python3 tests/verify_coverage.py                          # ตรวจว่าทุกฟังก์ชันถูกทดสอบ (100% AST)
```
เทสต์ทั้งหมดใช้ mock จึงไม่มีการสแกนหรือเชื่อมต่ออุปกรณ์จริง และไม่เขียนไฟล์ลง `output/`

---

## 9. ความปลอดภัยของไฟล์

ไฟล์เหล่านี้ถูก `.gitignore` กันไว้ไม่ให้ commit: `credential.json`, `api_keys.json`, `ipinfo_db/`, `*.pem`, `*.log`, `logs/`, `*.json`, `*.csv` และ `*.zip`
ห้ามแชร์ `credential.json`, `api_keys.json` หรือ `server_host_key.pem` ให้คนอื่น

## 10. แก้ปัญหาเบื้องต้น

| อาการ | วิธีแก้ |
|---|---|
| `Missing dependency: paramiko ...` | ติดตั้ง requirements ของ extras ตัวนั้น |
| `PermissionError` ตอนเปิด SCP server | ใช้ `--port 2222` หรือรันด้วย sudo |
| MAC/Vendor ขึ้น Unknown เยอะ | รันด้วย sudo/Administrator |
| หาไฟล์ผลสแกนไม่เจอ | ดูในโฟลเดอร์ `output/` |
