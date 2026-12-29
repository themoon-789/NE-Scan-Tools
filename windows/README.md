# 🪟 NE_Scan สำหรับ Windows 10 / 11 (v2.6.0)

โฟลเดอร์นี้รวมตัวเปิดและติดตั้ง shortcut สำหรับ Windows โดยแชร์โค้ดหลักจาก **`..\main-all-os\`**

## ความต้องการ
- Windows 10 หรือ Windows 11
- Python 3.8+ (ติดตั้งจาก python.org หรือ Microsoft Store โดยติ๊ก *Add python.exe to PATH*) — **ไม่ต้องติดตั้ง pip package เพิ่ม** สำหรับฟีเจอร์หลัก

## วิธีใช้งาน

### 1. เปิดใช้งานทันที
- **`launch_windows.bat`** — ดับเบิลคลิกเพื่อเลือกโหมด `[1] Desktop Web UI` หรือ `[2] Terminal Interactive CLI`
- **`launch_gui_windows.vbs`** — ดับเบิลคลิกเพื่อเปิด **Desktop Web UI** โดยไม่แสดงหน้าต่างดำ CMD

### 2. สร้าง Shortcut ที่ Desktop และ Start Menu
เปิด PowerShell ในโฟลเดอร์ `windows\` แล้วรัน:
```powershell
powershell -ExecutionPolicy Bypass -File .\install_windows.ps1
```
จะได้ Shortcut **`NE_Scan`** (Web UI) และ **`NE_Scan CLI`** ทั้งบน Desktop และ Start Menu

### 3. อัปเดตแอปผ่าน Git / GitHub
ดับเบิลคลิก **`update_windows.bat`** เพื่อดึงเวอร์ชันล่าสุดจาก GitHub (`git pull --ff-only`) ดูรายละเอียดเพิ่มที่ [..\main-all-os\docs\UPDATE_GUIDE.md](..\main-all-os\docs\UPDATE_GUIDE.md)

## ที่เก็บไฟล์ผลลัพธ์
ผลลัพธ์ทั้งหมด (CSV, JSON, HTML Map, Report) จะถูกบันทึกไว้ที่ **`..\main-all-os\output\`**

## หมายเหตุสิทธิ์และเครื่องมือเสริมบน Windows
- **Windows Security Audit / Security Monitor / ARP**: แนะนำคลิกขวา *Run as administrator*
- **Broadcast Monitor**: ต้องติดตั้ง [Npcap](https://npcap.com/) เพิ่มเติมหากต้องการดักจับแพ็กเก็ตสด
- **Cisco IOS Toolkit / SCP Server**: ติดตั้งเพิ่มเติมด้วย:
  ```powershell
  pip install -r ..\main-all-os\extras\CiscoIOS_v0.6\requirements.txt
  pip install -r ..\main-all-os\extras\siraspaces\requirements.txt
  ```
