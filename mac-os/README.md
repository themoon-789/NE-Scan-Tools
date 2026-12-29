# 🍎 NE_Scan สำหรับ macOS (v2.6.0)

โฟลเดอร์นี้รวมตัวสร้างโปรแกรม **`NE_Scan.app`** และตัวเปิดใช้งานสำหรับ macOS โดยแชร์โค้ดหลักจาก **`../main-all-os/`**

## ความต้องการ
- macOS 12 ขึ้นไป
- Python 3.8+ (`brew install python` หรือจาก python.org) — **ไม่ต้องติดตั้ง pip package เพิ่ม** สำหรับฟีเจอร์หลัก

## วิธีใช้งาน

### 1. สร้างโปรแกรม `NE_Scan.app` (ครั้งเดียว)
```bash
cd mac-os
python3 build_mac_app.py
```
จะได้ไฟล์ **`mac-os/NE_Scan.app`** พร้อมไอคอน `AppIcon.icns` — ดับเบิลคลิกเปิดหน้า **Desktop Web UI** ได้ทันที

> หากต้องการไฟล์ติดตั้ง `.dmg` สำหรับส่งต่อ:
> ```bash
> python3 build_mac_app.py --dmg
> ```

### 2. ติดตั้งลง `/Applications` + สร้างคำสั่ง `ne-scan`
```bash
cd mac-os
./install_mac.sh
```
- แอปจะถูกติดตั้งที่ `/Applications/NE_Scan.app` (เปิดผ่าน Spotlight / Launchpad ได้)
- สร้างคำสั่ง `~/.local/bin/ne-scan` (GUI) และ `~/.local/bin/ne-scan --cli` (CLI)

### 3. เปิดแบบ Terminal CLI โดยตรง
ดับเบิลคลิก **`NE_Scan_Terminal.command`** (หรือรัน `python3 ../main-all-os/main.py`)

### 4. อัปเดตแอปผ่าน Git / GitHub
```bash
cd mac-os
./update_mac.sh
```
จะดึงโค้ดล่าสุด + rebuild `NE_Scan.app` และอัปเดต `/Applications/NE_Scan.app` ให้อัตโนมัติ (ดูรายละเอียดเพิ่มที่ [../main-all-os/docs/UPDATE_GUIDE.md](../main-all-os/docs/UPDATE_GUIDE.md))

## ที่เก็บไฟล์ผลลัพธ์ (`NE_SCAN_HOME`)
- หากเปิด `NE_Scan.app` จากในโฟลเดอร์ `NE_Scan/mac-os/` ผลลัพธ์จะบันทึกที่ **`NE_Scan/main-all-os/output/`**
- หากย้าย `NE_Scan.app` ไปไว้ใน `/Applications` ผลลัพธ์จะบันทึกที่ **`~/Documents/NE_Scan/output/`** อัตโนมัติ

## หมายเหตุสิทธิ์ (Permissions)
- **Network Scanner / Topology Map**: แนะนำรันด้วย `sudo` เพื่ออ่าน ARP/MAC Table ได้ครบ
- **Broadcast Monitor**: ต้องใช้ `sudo` เพื่อดักจับ Packet ผ่าน `tcpdump`
