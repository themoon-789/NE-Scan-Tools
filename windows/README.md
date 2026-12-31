# 🪟 NE_Scan สำหรับ Windows 10 / 11 (v2.7.3)

โฟลเดอร์นี้รวมตัวเปิดและติดตั้ง shortcut สำหรับ Windows โดยแชร์โค้ดหลักจาก **`..\main-all-os\`** (สคริปต์สร้าง `.exe` อยู่ที่ `..\packaging\windows\build_win_exe.py`)

## ความต้องการ
- **กรณีใช้ไฟล์ `.exe` สำเร็จรูป**: ไม่ต้องติดตั้ง Python เพิ่ม ใช้งานบน Windows 10 / 11 (64-bit) ได้ทันที
- **กรณีรันจากซอร์สโค้ด**: Windows 10/11 + Python 3.11+ (ติ๊ก *Add python.exe to PATH*) และ `pip install "PySide6>=6.7" "certifi>=2024.8.30"` สำหรับ Native Desktop App (CLI หลักยังเป็น **Zero External Dependencies**)

## วิธีติดตั้งและใช้งาน

### 1. ติดตั้งจากไฟล์ Release `.exe` (ง่ายที่สุด)
1. ดาวน์โหลด `NE_Scan_v<ver>.exe` จากหน้า [GitHub Releases](https://github.com/themoon-789/NE-Scan-Tools/releases) และตรวจค่า SHA-256 เทียบกับ `SHA256SUMS.txt`
2. ดับเบิลคลิก `NE_Scan_v<ver>.exe` เพื่อเปิด **Standalone Native Desktop App** (หรือรัน `NE_Scan_v<ver>.exe --cli` / `--version` ใน PowerShell)
3. เนื่องจากไฟล์ยังไม่ได้ลงนาม Authenticode (SmartScreen) หากพบ *"Windows protected your PC"* ให้คลิก **More info** → **Run anyway**

> สำหรับผู้พัฒนาที่ต้องการสร้าง `.exe` เอง:
> ```powershell
> pip install "PySide6>=6.7" "certifi>=2024.8.30" pyinstaller
> python packaging\windows\build_win_exe.py
> ```

### 2. เปิดใช้งานจากซอร์สโค้ดทันที
- **`launch_windows.bat`** — ดับเบิลคลิกเพื่อเลือกโหมด `[1] Standalone Native Desktop App` หรือ `[2] Terminal Interactive CLI`
- **`launch_gui_windows.vbs`** — ดับเบิลคลิกเพื่อเปิด **Standalone Native Desktop App** โดยไม่แสดงหน้าต่างดำ CMD

### 3. สร้าง Shortcut ที่ Desktop และ Start Menu
เปิด PowerShell ในโฟลเดอร์ `windows\` แล้วรัน:
```powershell
powershell -ExecutionPolicy Bypass -File .\install_windows.ps1
```
จะได้ Shortcut **`NE_Scan`** (Desktop App) และ **`NE_Scan CLI`** ทั้งบน Desktop และ Start Menu

### 4. อัปเดตแอปและเลือกช่อง Stable / Beta
- **`stable` (ค่าเริ่มต้น)**: รับเฉพาะ Release ตัวจริง ข้ามเวอร์ชัน `-beta.` ทั้งหมด
- **`beta` (opt-in)**: รับ Pre-release `vX.Y.Z-beta.YYYYMMDDNN` พร้อมป้าย **BETA** ใน Native Desktop App, CLI, `--status` และข้อมูลไฟล์ `.exe`
- ดับเบิลคลิก **`update_windows.bat`** เพื่ออัปเดตผ่าน Git หรือสลับช่องอัปเดตด้วยคำสั่ง:
  ```powershell
  python ..\main-all-os\updater.py --channel beta --check
  python ..\main-all-os\updater.py --channel stable --status
  ```
  หรือสลับในหน้า Dashboard ของ Native Desktop App (ต้องกดยืนยันก่อนเปลี่ยนเป็น Beta) ดูเพิ่มที่ [..\main-all-os\docs\UPDATE_GUIDE.md](..\main-all-os\docs\UPDATE_GUIDE.md)

> **สำหรับผู้พัฒนา**: ห้ามแก้เลขเวอร์ชันด้วยมือ — ใช้ `python scripts\bump_version.py <version>` จาก root ของ repository

## ที่เก็บไฟล์ผลลัพธ์
- กรณีรันจากซอร์สโค้ด: ผลลัพธ์บันทึกที่ **`..\main-all-os\output\`**
- กรณีรันจาก `.exe`: ผลลัพธ์บันทึกในโฟลเดอร์ `output\` ข้างไฟล์ `.exe` (หรือ `Documents\NE_Scan\output\` หากโฟลเดอร์นั้นเขียนไม่ได้)

## หมายเหตุสิทธิ์และเครื่องมือเสริมบน Windows
- **Windows Security Audit / Security Monitor / ARP**: แนะนำคลิกขวา *Run as administrator*
- **Broadcast Monitor**: ต้องติดตั้ง [Npcap](https://npcap.com/) เพิ่มเติมหากต้องการดักจับแพ็กเก็ตสด
- **Cisco IOS Toolkit / SCP Server**: ติดตั้งเพิ่มเติมด้วย:
  ```powershell
  pip install -r ..\main-all-os\extras\CiscoIOS_v0.6\requirements.txt
  pip install -r ..\main-all-os\extras\siraspaces\requirements.txt
  ```
