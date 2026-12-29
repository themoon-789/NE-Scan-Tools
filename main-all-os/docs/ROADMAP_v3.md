# 🚀 NE_Scan v3.0 Roadmap — แผนพัฒนาเวอร์ชันถัดไป

เอกสารนี้สรุปสิ่งที่ปรับปรุงไปแล้วใน **v2.6.0 (DB 2026-12)** ข้อจำกัดที่ยังหลงเหลือ และแนวทางออกแบบ **NE_Scan v3.0** เพื่อให้ง่ายต่อการใช้งาน ดูแลต่อได้ และรองรับเครือข่ายยุคใหม่
*(ดูพิมพ์เขียว SDLC & Open-Core ฉบับเต็มที่ [SDLC_ARCHITECTURE.md](SDLC_ARCHITECTURE.md))*

---

## 1. สิ่งที่ปรับปรุงแล้วใน v2.5.x (2.5.0 – 2.5.1)

- **Single-Source-of-Truth Database (`mac_ip_db.py`)**
  - รวมฐานข้อมูล MAC/OUI จาก `network_scanner.py` และ `bcast_simple.py` พร้อมตัดซ้ำและแก้ไขรายการผิดพลาด → **2,040 OUI prefixes / 69 vendors**
  - เพิ่ม Vendor ยุคใหม่: Ubiquiti, MikroTik, Aruba/HPE, Fortinet, Palo Alto, Cisco Meraki, Juniper, Ruijie, Sophos, ZyXEL, Ruckus, Reolink, Proxmox, Synology, QNAP, Supermicro, Lenovo, Espressif, Tuya, Shelly, SpaceX/Starlink, Brother, Canon, Epson และ Raspberry Pi รุ่นใหม่
  - รองรับการตรวจจับ **Private / Randomized MAC (LAA)** และรูปแบบ Cisco dotted (`0050.56ab.cdef`) / bare 12-hex
  - เพิ่ม Optional **IEEE OUI CSV Cache Updater** (`lookup_tool.py --update-oui`) โดยไม่ทำให้ core ต้องพึ่งพา third-party library
  - เพิ่มฐานข้อมูล **IPv4 / IPv6 Special Ranges (IANA/RFC 23 ช่วง)** และ **Known IP Services (DNS / Cloud / Multicast / Container 40 รายการ)** พร้อมตัวคำนวณ Subnet + Cisco Wildcard Mask
- **UX & Bug Fixes**
  - เมนูหลัก `main.py` จัดเป็น 4 หมวดชัดเจน พร้อมแถบสถานะ Local IP / Scope / Default Subnet / OUI DB
  - เพิ่มเมนู `[E]` **IP/MAC/Subnet Lookup Tool** (`lookup_tool.py`) และ `[F]` **Security Monitor** (`security_monitor.py`)
  - รองรับ `-V/--version`, `-m lookup`, `-m sec`, และค่าเริ่มต้นเมื่อกด Enter ใน Subnet Full Scan
  - `network_scanner.py` รองรับ CLI flags (`-t`, `-o`, `--threads`, `--map`, `--no-open`) และส่งออกคอลัมน์ `OS` ใน CSV
  - `monitor.py` และ `subnet_full_scan` แสดงและบันทึก **Vendor** อัตโนมัติ
  - แก้บั๊ก `import json` ที่หายไปใน `bcast_simple.py` (บน Windows) และแก้ typo `\bllpd\b` → `\blldp\b` ใน `broadcast_monitor.py`
  - เพิ่มพอร์ตยุคใหม่ (`Proxmox-VE 8006`, `Ollama-LLM 11434`, `Tailscale 41641`, `WireGuard 51820`) และ CVE Check เพิ่มเติม (Cisco IOS XE `CVE-2023-20198` / `CVE-2023-20273`, FortiOS `CVE-2024-21762`, OpenSSH `CVE-2024-6387`, Apache `CVE-2021-41773`)

### ข้อจำกัดที่ยังเหลือ (เหตุผลที่ควรทำ v3.0)
- โค้ด Discovery (`ping_host`, `get_mac`, `detect_os_ttl`, `detect_windows_version`) ยังซ้ำกันอยู่ในหลายไฟล์ (`main.py`, `monitor.py`, `network_scanner.py`, `network_mapper.py`)
- การสแกนยังใช้ `ThreadPoolExecutor` ต่อไฟล์ ไม่รองรับ `asyncio` และยังไม่รองรับ IPv6 Neighbor Discovery (NDP)
- เก็บประวัติการสแกนเป็นไฟล์ JSON/CSV แยกกัน ยังไม่มี Asset Inventory Database หรือการแจ้งเตือนอัตโนมัติ
- ยังไม่มี Local Web Dashboard สำหรับกดสั่งสแกนและดู Topology/CVE ในหน้าเดียว

---

## 2. วิสัยทัศน์และสถาปัตยกรรม NE_Scan v3.0

> **หลักการสำคัญ (Backward Compatibility):**
> Core ของ v3.0 ยังคงเป็น **Zero External Dependencies (Pure Python 3.10+)** และคำสั่ง CLI/เมนูเดิมทั้งหมดยังคงใช้งานได้

### 2.1 Refactor เป็น Python Package (`ne_scan/`)
```
ne_scan/
├── core/
│   ├── discovery.py     # รวม ping / TCP probe / ARP / IPv6 NDP ไว้จุดเดียว
│   ├── fingerprint.py   # OS / TTL / HTTP / SMB / SSH banner fingerprinting
│   ├── db.py            # ต่อยอดจาก mac_ip_db.py + SQLite asset store
│   └── paths.py         # ต่อยอดจาก ne_paths.py
├── scanners/            # port, vuln, net_device, windows, broadcast
├── topology/            # ต่อยอดจาก network_mapper.py
├── integrations/        # CiscoIOS, siraspaces, webhooks
├── ui/
│   ├── cli.py           # เมนู CLI แบบใหม่ + progress bar
│   └── web.py           # Local Web UI (http.server + offline HTML/JS)
└── profiles/            # Scan profiles แบบ JSON/TOML
```

### 2.2 การค้นหาอุปกรณ์ที่เร็วและลึกขึ้น
- เปลี่ยน core host/port scanner เป็น `asyncio` (ลด overhead เมื่อสแกน `/22` หรือ `/16`)
- เพิ่ม **IPv6 Discovery** (`ff02::1` multicast ping + Neighbor table / `ip -6 neigh`)
- เพิ่ม **Passive Enrichment** จาก mDNS (5353), SSDP (1900), WS-Discovery (3702), LLDP/CDP เพื่อดึงรุ่นอุปกรณ์และ firmware จริง
- เพิ่ม **Optional Accelerator**: ตรวจจับอัตโนมัติถ้าเครื่องมี `nmap` หรือ `scapy` ติดตั้งอยู่

### 2.3 Persistent SQLite Asset & Scan History DB
- แทนที่ `monitor_baseline.json` ด้วย `data/ne_scan.sqlite` (ใช้ `sqlite3` ใน stdlib)
- เก็บตาราง: `assets`, `mac_history`, `scans`, `findings`, `notes_tags`
- ตรวจจับความผิดปกติอัตโนมัติ:
  - **New / Gone Device** พร้อมเวลาที่พบครั้งแรกและครั้งล่าสุด
  - **ARP Spoofing / IP Conflict / MAC Flapping** (IP เดียวแต่ MAC เปลี่ยนกะทันหัน)
  - รองรับการติด Tag / Note ให้กับอุปกรณ์ (เช่น `Core-SW-Floor2`, `CCTV-Gate1`)

### 2.4 Local Web UI Dashboard (Pure Python, Offline-First)
- สั่งเปิดด้วย `python3 main.py --web` (`http://127.0.0.1:8765`, bind เฉพาะ localhost เพื่อความปลอดภัย)
- ใช้ `http.server` + REST JSON API + Single-file HTML5/SVG (ไม่พึ่ง CDN)
- ฟีเจอร์หลัก: สั่งรันสแกน, ดู Topology สด, ค้นหา Asset/MAC/IP, เปรียบเทียบ Scan Diff, และดูกราฟแนวโน้ม CVE

### 2.5 Automation, Profiles & Alerting
- **Scan Profiles**: กำหนด preset เช่น `cctv-audit.toml`, `branch-quick.toml`, `cisco-baseline.toml`
- **Scheduler**: รันตามรอบเวลา (รองรับ cron / launchd / Windows Task Scheduler)
- **Notifications (Optional via `urllib.request`)**: แจ้งเตือนเมื่อพบอุปกรณ์แปลกปลอมหรือช่องโหว่ CRITICAL ผ่าน **Discord / Telegram / Slack / Webhook / SMTP**

### 2.6 Cisco & Multi-Vendor Automation v2
- เพิ่ม Optional backend (`netmiko` / `napalm`) รองรับ Cisco IOS/IOS-XE/NX-OS, FortiGate, MikroTik, Aruba
- **Config Backup Diff**: เทียบ running-config วันนี้กับเมื่อวาน พร้อมแจ้งเตือนบรรทัดที่เปลี่ยน
- **Offline IOS-XE Version → CVE Matcher**: อ่าน `show version` แล้วจับคู่กับรายการช่องโหว่ที่ทราบอัตโนมัติ

---

## 3. แผนปล่อยเวอร์ชัน (Phased Milestones)

| ระยะ | เป้าหมายหลัก | เกณฑ์สำเร็จ |
|---|---|---|
| **v3.0-alpha** | ย้ายโค้ดเป็น `ne_scan/` package, รวม Discovery/ARP/OS engine ไว้ที่เดียว, เพิ่ม SQLite Asset Store | ลดโค้ดซ้ำ ≥ 60%, CLI เดิมทำงานครบ, coverage 100% |
| **v3.0-beta** | `asyncio` scanner, IPv6 NDP, ARP spoofing alert, Scan Profiles + Webhook/Telegram/Discord | สแกน `/24` เร็วขึ้นอย่างชัดเจน, แจ้งเตือนทำงานได้ |
| **v3.0 GA** | Local Web UI Dashboard, Cisco Config Diff + Version-to-CVE matcher, เอกสารครบ | ใช้งานผ่านทั้ง CLI และ Browser ได้แบบ offline 100% |
