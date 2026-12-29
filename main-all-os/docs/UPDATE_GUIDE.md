# 🔄 คู่มือการอัปเดต NE_Scan และการเชื่อมต่อกับ Git / GitHub

เอกสารนี้อธิบายสถาปัตยกรรมการอัปเดตแอป **NE_Scan**, วิธีอัปเดตฝั่งผู้ใช้งาน (macOS / Windows / Linux) และขั้นตอนออกเวอร์ชันใหม่ฝั่งผู้พัฒนาผ่าน GitHub (`themoon-789/NE-Scan-Tools`)

---

## 🏗️ สถาปัตยกรรมการอัปเดต (How Updates Connect to Git)

```mermaid
flowchart LR
    DEV["ผู้พัฒนา (Local)"] -->|"1. แก้โค้ด + Test 100%"| GIT["git commit & tag vX.Y.Z"]
    GIT -->|"2. git push origin main --tags"| GH["GitHub: themoon-789/NE-Scan-Tools"]
    GH -->|"3. GitHub Releases"| API["GitHub REST API (/releases/latest & /commits/main)"]
    API -->|"Check update"| UPD["updater.py / Desktop Web UI / เมนู U"]
    UPD -->|"git fetch + pull --ff-only"| CLI["เครื่องผู้ใช้ (main-all-os)"]
    CLI -->|"macOS auto-rebuild"| MAC["mac-os/NE_Scan.app"]
```

- **แหล่งความจริงเดียว (Single Source of Truth)**: branch **`main`** บน GitHub `themoon-789/NE-Scan-Tools`
- **ล็อกสิทธิ์ผู้ปล่อยอัปเดต (Owner-Only Lock)**:
  - GitHub Repository มี **`themoon-789`** เป็น Admin และเจ้าของเพียงคนเดียว (ไม่มี collaborator คนอื่น)
  - GitHub **Rulesets** ป้องกันการลบ/force-push branch `main` และป้องกันการลบ/แก้ทับ tag `v*`
  - `updater.py` ตรวจยืนยัน **`ALLOWED_OWNER = "themoon-789"`** 3 ชั้น: **repo owner**, **GitHub Release `author.login`** (อนุญาตเฉพาะ `themoon-789` หรือ `github-actions[bot]` จาก tag-release workflow ของ `themoon-789` ที่ถูก Ruleset ป้องกันไว้), และ **`origin` remote URL** (หากไม่ตรงจะปฏิเสธอัปเดตทันที)
- **เวอร์ชันแอปและฐานข้อมูล**: เก็บไว้ที่จุดเดียวคือ `main-all-os/mac_ip_db.py` (`APP_VERSION` และ `DB_UPDATED`) — ทุกสคริปต์, Desktop Web UI และ `NE_Scan.app` ดึงค่านี้ไปแสดงอัตโนมัติ
- **ความปลอดภัย**: ตัวอัปเดตใช้ `git pull --ff-only` เท่านั้น และจะปฏิเสธการอัปเดตถ้ามีไฟล์ที่แก้ไขค้างอยู่ (`dirty tree`) เพื่อไม่ให้เขียนทับงานของผู้ใช้
- **ไฟล์ส่วนตัวไม่หาย**: `credential.json`, `*.pem`, `data/`, `output/`, `oui_cache.json` และ `monitor_baseline.json` ถูก `.gitignore` กันไว้ทั้งหมด

---

## 🏷️ แนวทางการกำหนดเลขเวอร์ชัน (Semantic Versioning)

NE_Scan ใช้รูปแบบ **`vMAJOR.MINOR.PATCH`** โดยเริ่มต้นสายใหม่จาก:
- **`v2.5.0`** — All-OS Edition baseline (`main-all-os/`, `mac-os/`, `windows/`, Desktop Web UI, Git Updater)
- **`v2.5.1`** — ล็อกสิทธิ์อัปเดตเฉพาะ `themoon-789`, เปิด GitHub Rulesets และรวมเลขเวอร์ชันทุกสคริปต์ให้ตรงกันทั้งหมด
- **`v2.6.0`** *(ปัจจุบัน)* — Enterprise DevSecOps Foundation (`pyproject.toml`, GitHub Actions CI/Release, Multi-OS Matrix, Ruff, Bandit, Secret Guard, SBOM, SHA-256, `SDLC_ARCHITECTURE.md`)

| หลัก | เมื่อไหร่ควรขยับ | ตัวอย่าง |
|---|---|---|
| **PATCH** (`v2.5.x`) | แก้บั๊ก, อัปเดต OUI/IP/CVE, แก้คู่มือ, ปรับความปลอดภัยเล็กน้อย | `v2.5.1` → `v2.5.2` |
| **MINOR** (`v2.x.0`) | เพิ่มฟีเจอร์ใหม่หรือเครื่องมือใหม่ที่ยังใช้ร่วมกับเดิมได้ | `v2.5.1` → `v2.6.0` |
| **MAJOR** (`vx.0.0`) | เปลี่ยนโครงสร้างใหญ่ (เช่น Refactor เป็น `ne_scan/` package ตาม [ROADMAP_v3.md](ROADMAP_v3.md)) | `v2.6.x` → `v3.0.0` |

> **ข้อสำคัญ**: เวลาจะเปลี่ยนเลขเวอร์ชัน ให้แก้ที่ `main-all-os/mac_ip_db.py` (`APP_VERSION`, `DB_UPDATED`) จุดเดียว แล้วทุกโมดูลและ `NE_Scan.app` (หลัง rebuild) จะตรงกันทั้งหมด

---

## 👤 ส่วนที่ 1: วิธีอัปเดตแอป (ฝั่งผู้ใช้งาน)

### วิธีที่ 1: ผ่าน Desktop Web UI (แนะนำ)
1. เปิดโปรแกรม **NE_Scan** (`mac-os/NE_Scan.app`, `windows\launch_gui_windows.vbs`, หรือ `python3 main-all-os/app_launcher.py`)
2. ที่หน้า **Dashboard** → การ์ด **App Update (Git / GitHub)**
3. กด **ตรวจสอบอัปเดต (Check)** เพื่อเทียบเวอร์ชันและ commit กับ GitHub
4. หากมีเวอร์ชันใหม่ กด **อัปเดตทันที (Git Pull + Rebuild App)** แล้วปิด-เปิดแอปใหม่อีกครั้ง

### วิธีที่ 2: ผ่านคำสั่ง CLI หรือเมนู `[U]`
```bash
# ดูเวอร์ชันและสถานะ Git ปัจจุบัน
python3 main-all-os/updater.py --status

# เช็คอัปเดตจาก GitHub
python3 main-all-os/updater.py --check
# หรือผ่านเมนูหลัก
python3 main-all-os/main.py -m update

# อัปเดตทันที (และ rebuild mac-os/NE_Scan.app บน macOS)
python3 main-all-os/updater.py --apply
```

### วิธีที่ 3: สคริปต์คลิกเดียวแยกตาม OS
- **macOS**:
  ```bash
  ./mac-os/update_mac.sh
  ```
  สคริปต์จะดึงโค้ดล่าสุด + rebuild `mac-os/NE_Scan.app` และหากพบ `/Applications/NE_Scan.app` จะอัปเดตให้ด้วยอัตโนมัติ
- **Windows 10/11**:
  ดับเบิลคลิก **`windows\update_windows.bat`**

### กรณีติดตั้งจากไฟล์ ZIP (ไม่มีโฟลเดอร์ `.git`)
หากเดิมดาวน์โหลดเป็น `.zip` จะใช้ `--apply` อัตโนมัติไม่ได้ แนะนำเปลี่ยนมาใช้ `git clone`:
```bash
git clone https://github.com/themoon-789/NE-Scan-Tools.git
```
(แล้วย้ายไฟล์ `data/`, `output/` หรือ `credential.json` เดิมมาวางใน `main-all-os/` ตามต้องการ)

---

## 🛠️ ส่วนที่ 2: การเชื่อมต่อ Git และออกเวอร์ชันใหม่ (ฝั่งผู้พัฒนา)

### กฎการใช้งาน Branch
- **`main`** — เวอร์ชันใช้งานจริง (ต้องผ่าน Unit Test + Coverage 100% เสมอ)
- **`feat/<name>` / `fix/<name>`** — แตก branch สำหรับพัฒนาฟีเจอร์ใหม่หรือแก้บั๊ก แล้วค่อย merge กลับ `main`

### Checklist ออก Release ใหม่ (เช่น `v2.6.0`)

1. **อัปเดตเลขเวอร์ชันและวันที่ฐานข้อมูล**
   แก้ `APP_VERSION` และ `DB_UPDATED` ใน `main-all-os/mac_ip_db.py`:
   ```python
   APP_VERSION = "2.6.0"
   DB_UPDATED = "2027-01"
   ```

2. **ทดสอบและตรวจ Coverage ให้ครบ 100%**
   ```bash
   cd main-all-os
   python3 -m unittest discover -s tests -p "test_*.py" -v
   python3 tests/verify_coverage.py
   ```

3. **ตรวจสอบไฟล์ก่อน Commit (ห้ามมีไฟล์ sensitive!)**
   ```bash
   cd ..
   git status
   git add -A
   git diff --cached --name-only
   ```
   เช็คว่าไม่มี `credential.json`, `remoteServer.json`, `devices_ip.txt`, `*.pem`, `*.log`, `output/`, `NE_Scan.app/`

4. **Commit, ติด Tag และ Push ขึ้น GitHub**
   ```bash
   git commit -m "release: NE_Scan v2.6.0"
   git tag -a v2.6.0 -m "NE_Scan v2.6.0"
   git push origin main --tags
   ```

5. **สร้าง GitHub Release (เพื่อให้ปุ่ม Check Update แจ้งเวอร์ชันใหม่)**
   ```bash
   # (ตัวเลือก) สร้าง .dmg บน macOS เพื่อแนบใน Release
   python3 mac-os/build_mac_app.py --dmg

   gh release create v2.6.0 \
     --title "NE_Scan v2.6.0" \
     --notes "สรุปฟีเจอร์และสิ่งที่แก้ไขในเวอร์ชันนี้"
   ```

### การ Rollback กลับเวอร์ชันก่อนหน้า
```bash
git fetch --tags
git checkout v2.5.1
# หากต้องการ rebuild แอป macOS ให้ตรงเวอร์ชันเก่า
python3 mac-os/build_mac_app.py
```

---

## ❓ แก้ปัญหาที่พบบ่อย

| อาการ | วิธีแก้ |
|---|---|
| `พบไฟล์ที่แก้ไขค้างอยู่ (uncommitted changes)` | รัน `git status` แล้ว `git stash` หรือ `git commit` ก่อนอัปเดต |
| `Not a git repository` | ติดตั้งใหม่ด้วย `git clone https://github.com/themoon-789/NE-Scan-Tools.git` |
| `git pull --ff-only failed` | มี commit แยกสายในเครื่อง รัน `git status` / `git log` เพื่อตรวจหรือ `git reset --hard origin/main` (ระวังการแก้ค้างในเครื่องหาย) |
| API Rate Limit / ออฟไลน์ | เชื่อมต่ออินเทอร์เน็ต หรือดูสถานะในเครื่องด้วย `updater.py --status` |
| `Untrusted repository owner / release author / git remote` | ตัวอัปเดตตรวจพบว่าแหล่งอัปเดตไม่ใช่ของ `themoon-789` จึงปฏิเสธเพื่อความปลอดภัย |
