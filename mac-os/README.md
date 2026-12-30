# 🍎 NE_Scan สำหรับ macOS (v2.7.0)

โฟลเดอร์นี้รวมตัวเปิดและสคริปต์ติดตั้งสำหรับ macOS โดยแชร์โค้ดหลักจาก **`../main-all-os/`** (ตัวสร้าง `.app`/`.dmg` อยู่ที่ `../packaging/macos/build_mac_app.py`)

## ความต้องการ
- macOS 12 ขึ้นไป
- Python 3.11+ (`brew install python` หรือจาก python.org) และ `"PySide6>=6.7"` + `"certifi>=2024.8.30"` สำหรับรัน Native Desktop App จากซอร์สโค้ด (CLI หลักยังเป็น **Zero External Dependencies**)

## วิธีติดตั้งและใช้งาน

### 1. ติดตั้งจากไฟล์ Release `.dmg` (ง่ายที่สุด)
1. ดาวน์โหลด `NE_Scan_v<ver>.dmg` จากหน้า [GitHub Releases](https://github.com/themoon-789/NE-Scan-Tools/releases) และตรวจ SHA-256 กับ `SHA256SUMS.txt`
2. เปิดไฟล์ `.dmg` แล้วลาก **`NE_Scan.app`** (หรือ **`NE_Scan BETA.app`** สำหรับรุ่น Beta) ลงใน `/Applications`
3. เนื่องจากไฟล์ยังไม่ได้ลงนาม Apple Developer (Gatekeeper) ให้คลิกขวา (Control-click) ที่แอป → **Open** → **Open** (หรือรัน `xattr -cr "/Applications/NE_Scan.app"` / `NE_Scan BETA.app`)

### 2. สร้างโปรแกรม `NE_Scan.app` / `.dmg` จากซอร์สโค้ด
```bash
# รันจาก root ของ repository
python3 packaging/macos/build_mac_app.py --mode pyinstaller         # สร้าง standalone mac-os/NE_Scan.app
python3 packaging/macos/build_mac_app.py --mode pyinstaller --dmg   # สร้าง NE_Scan_v<ver>.dmg
```
จะได้ไฟล์ **`mac-os/NE_Scan.app`** แบบ Standalone Native Desktop (PySide6 / Qt 6) พร้อมไอคอน **Infinity (`∞`) `AppIcon.icns`** — ดับเบิลคลิกเปิดหน้าต่างแอพได้ทันทีโดยไม่เปิด Browser

### 3. ติดตั้งลง `/Applications` + สร้างคำสั่ง `ne-scan`
```bash
cd mac-os
./install_mac.sh
```
- แอปจะถูกติดตั้งที่ `/Applications/NE_Scan.app` (เปิดผ่าน Spotlight / Launchpad ได้)
- สร้างคำสั่ง `~/.local/bin/ne-scan` (GUI) และ `~/.local/bin/ne-scan --cli` (CLI)

### 4. เปิดแบบ Terminal CLI โดยตรง
ดับเบิลคลิก **`NE_Scan_Terminal.command`** (หรือรัน `python3 ../main-all-os/main.py`)

### 5. อัปเดตแอปและเลือกช่อง Stable / Beta
- **`stable` (ค่าเริ่มต้น)**: รับเฉพาะเวอร์ชันใช้งานจริง ข้าม build `-beta.` ทั้งหมด
- **`beta` (opt-in)**: รับ Pre-release `vX.Y.Z-beta.YYYYMMDDNN` พร้อมป้าย **BETA** ใน Native Desktop App, CLI, `--status` และชื่อแอปใน `.dmg`
```bash
cd mac-os
./update_mac.sh

# สลับช่องรับอัปเดตผ่าน CLI (บันทึกใน ~/Library/Application Support/NE_Scan/config.json)
python3 ../main-all-os/updater.py --channel beta --check
python3 ../main-all-os/updater.py --channel stable --status
```
หรือสลับช่อง **Stable / Beta** ในหน้า Dashboard ของ Native Desktop App (มีหน้าต่างยืนยันก่อนเข้าสู่ Beta) ดูเพิ่มที่ [../main-all-os/docs/UPDATE_GUIDE.md](../main-all-os/docs/UPDATE_GUIDE.md)

> **สำหรับผู้พัฒนา**: ห้ามแก้เลขเวอร์ชันด้วยมือ — ใช้ `python3 scripts/bump_version.py <version>` และรัน `python3 scripts/verify_and_pack.py` หลังแก้โค้ดทุกครั้งเพื่อทดสอบ + repack `NE_Scan.app`

## ที่เก็บไฟล์ผลลัพธ์ (`NE_SCAN_HOME`)
- หากเปิด `NE_Scan.app` จากในโฟลเดอร์ `NE_Scan/mac-os/` ผลลัพธ์จะบันทึกที่ **`NE_Scan/main-all-os/output/`**
- หากย้าย `NE_Scan.app` (หรือ `NE_Scan BETA.app`) ไปไว้ใน `/Applications` ผลลัพธ์จะบันทึกที่ **`~/Documents/NE_Scan/output/`** อัตโนมัติ

## หมายเหตุสิทธิ์ (Permissions)
- **Network Scanner / Topology Map**: แนะนำรันด้วย `sudo` เพื่ออ่าน ARP/MAC Table ได้ครบ
- **Broadcast Monitor**: ต้องใช้ `sudo` เพื่อดักจับ Packet ผ่าน `tcpdump`
