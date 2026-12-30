# 🔄 คู่มือการอัปเดต NE_Scan และการเชื่อมต่อกับ Git / GitHub

เอกสารนี้อธิบายสถาปัตยกรรมการอัปเดตแอป **NE_Scan**, ระบบ **Update Channels (`stable` vs `beta`)**, วิธีอัปเดตฝั่งผู้ใช้งาน และขั้นตอนออกเวอร์ชันใหม่ฝั่งผู้พัฒนาผ่าน GitHub (`themoon-789/NE-Scan-Tools`)

---

## 🏗️ สถาปัตยกรรมการอัปเดต (How Updates Connect to Git)

```mermaid
flowchart LR
    DEV["ผู้พัฒนา (Local)"] -->|"1. bump_version.py + Test 100%"| PR["PR → main (CI 3 OS)"]
    PR -->|"2. tag vX.Y.Z หรือ -beta.YYYYMMDDNN"| GH["GitHub: themoon-789/NE-Scan-Tools"]
    GH -->|"3. Release Workflow"| REL["GitHub Releases (.dmg, .exe, .whl, SBOM, SHA256SUMS)"]
    REL -->|"Channel: stable / beta"| UPD["updater.py / Native Desktop App / เมนู U"]
    UPD -->|"git fetch + pull --ff-only"| CLI["เครื่องผู้ใช้ (main-all-os)"]
    CLI -->|"macOS auto-rebuild"| MAC["mac-os/NE_Scan.app"]
```

- **แหล่งความจริงเดียว (Single Source of Truth)**:
  - โค้ด: branch **`main`** (Trunk-based development)
  - เวอร์ชัน: `main-all-os/ne_version.py` (`__version__`) จัดการร่วมกับ `scripts/bump_version.py`
- **ล็อกสิทธิ์ผู้ปล่อยอัปเดต (Owner-Only Lock)**:
  - `updater.py` ตรวจยืนยัน **`ALLOWED_OWNER = "themoon-789"`** 3 ชั้น: **repo owner**, **GitHub Release `author.login`** (อนุญาตเฉพาะ `themoon-789` หรือ `github-actions[bot]`), และ **`origin` remote URL** (ใช้ `git pull --ff-only` บน clean tree เท่านั้น)
- **ไฟล์ส่วนตัวไม่หาย**: `credential.json`, `*.pem`, `data/`, `output/`, `oui_cache.json` และ `monitor_baseline.json` ถูก `.gitignore` กันไว้ทั้งหมด ส่วนค่า channel ผู้ใช้ถูกเก็บแยกไว้นอก repo

---

## 🔀 ช่องรับอัปเดต (Update Channels: `stable` vs `beta`)

NE_Scan รองรับ 2 ช่องอัปเดต (ค่าเริ่มต้นคือ **`stable`**):

| ช่อง (Channel) | รูปแบบ Tag ที่รับ | พฤติกรรมของ Updater | การแสดงผล |
|---|---|---|---|
| **`stable`** *(ค่าเริ่มต้น)* | `vMAJOR.MINOR.PATCH` | ใช้ `/releases/latest`, ข้าม tag ที่มี `-beta.` และ Pre-release ทั้งหมด | แสดงเวอร์ชันปกติ (`NE_Scan`) |
| **`beta`** *(opt-in)* | `vMAJOR.MINOR.PATCH-beta.YYYYMMDDNN` + Stable | ดู `/releases` ทั้งหมดและเลือกเวอร์ชันสูงสุดตาม SemVer (`beta.01 < beta.02 < 2.7.0`) | แสดงป้าย **BETA** ใน Native Desktop App, CLI, `--status`, `.dmg`, `.exe` |

### วิธีเก็บค่า Channel ของผู้ใช้ (นอก Repo)
ตัวเลือก `--channel` ถูกบันทึกลงไฟล์ `config.json` ระดับผู้ใช้ (ห้ามเก็บใน Git repo):
- **macOS**: `~/Library/Application Support/NE_Scan/config.json`
- **Windows**: `%APPDATA%\NE_Scan\config.json`
- **Linux**: `~/.config/ne_scan/config.json` (หรือ `$XDG_CONFIG_HOME/ne_scan/config.json`)

---

## 🏷️ แนวทางการกำหนดเลขเวอร์ชัน (Semantic Versioning & Beta)

- **Stable**: `vMAJOR.MINOR.PATCH` (เช่น `v2.6.0`, `v2.7.0`)
- **Beta Pre-release**: `vMAJOR.MINOR.PATCH-beta.YYYYMMDDNN` โดย `NN` เริ่มที่ `01` เพื่อออกได้หลายตัวต่อวัน ไม่มีขั้น `rc` พร้อมเมื่อไรออกตัวจริง `vX.Y.Z`
- ใน `pyproject.toml` ใช้รูปแบบ PEP 440 อัตโนมัติ (`2.7.0b2026123001`) และใน Apple `Info.plist` ค่า `CFBundleShortVersionString`/`CFBundleVersion` ใช้เลขล้วน (`2.7.0`) พร้อมใส่คำว่า **BETA** ในชื่อแอป (`CFBundleDisplayName`/`CFBundleName`)

| หลัก | เมื่อไหร่ควรขยับ | ตัวอย่าง |
|---|---|---|
| **PATCH** (`v2.6.x`) | แก้บั๊ก, อัปเดต OUI/IP/CVE, แก้คู่มือ | `v2.6.0` → `v2.6.1` |
| **MINOR** (`v2.x.0`) | เพิ่มฟีเจอร์ใหม่ (รวมสาย `-beta.YYYYMMDDNN`) | `v2.6.0` → `v2.7.0-beta.2026123001` → `v2.7.0` |
| **MAJOR** (`vx.0.0`) | เปลี่ยนโครงสร้างใหญ่ (เช่น [ROADMAP_v3.md](ROADMAP_v3.md)) | `v2.7.x` → `v3.0.0` |

> **ข้อสำคัญ**: **ห้ามแก้เลขเวอร์ชันด้วยมือ** — ให้รัน `python3 scripts/bump_version.py <version>` ทุกครั้ง และ CI (`release.yml`) จะรัน `--check "$GITHUB_REF_NAME"` เพื่อ block หากเลข tag ไม่ตรงกับโค้ด

---

## 👤 ส่วนที่ 1: วิธีอัปเดตแอป (ฝั่งผู้ใช้งาน)

### วิธีที่ 1: ผ่าน Standalone Native Desktop App (แนะนำ)
1. เปิดโปรแกรม **NE_Scan** (`NE_Scan.app`, `NE_Scan_v<ver>.exe`, `windows\launch_gui_windows.vbs`, หรือ `python3 main-all-os/app_launcher.py`)
2. ที่หน้า **Dashboard** → การ์ด **App Update (Git / GitHub)**
3. เลือกช่อง **Stable (แนะนำ)** หรือ **Beta (Pre-release)** *(การเปลี่ยนเป็น Beta จะขึ้นกล่องยืนยันก่อน)*
4. กด **ตรวจสอบอัปเดต (Check)** หรือ **อัปเดตทันที (Git Pull + Rebuild App)**

### ทดสอบการเชื่อมต่อ Update & Database Servers (`ne_sources.py`)

```bash
python3 main-all-os/ne_sources.py --check
python3 main-all-os/ne_sources.py --check --category app_update
```

> **Database Sources & Reference Registry (`2026-12`, 17 endpoints in `ne_sources.py`)**:
> - `mac_ip_db.py`: `https://standards-oui.ieee.org/oui/oui.csv`, `https://api.macvendors.com/{mac}`, IANA IPv4/IPv6 Special Registries (`iana-ipv4-special-registry-1.csv`, `iana-ipv6-special-registry-1.csv`) — **2,070 OUIs / 69 vendors, 23 RFC ranges, 46 service ranges**
> - `port_scanner.py`: `https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv` — **415 service ports**
> - `vuln_scanner.py`: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, `https://nvd.nist.gov/vuln/detail/` — **31 CVEs / 8 categories**
> - `ne_toolkit/mibs.py`: Offline SNMP MIB Database (**20 modules / 318 OIDs**)
> - `ne_intel.py`, `updater.py` & `network_mapper.py`: IPinfo Sample CSVs + Live API (`ipinfo.io`), VirusTotal v3 (`virustotal.com`), GitHub Releases/Commits API (`api.github.com`, `github.com`), `https://api.ipify.org`

### วิธีที่ 2: ผ่านคำสั่ง CLI หรือเมนู `[U]`
```bash
# ดูเวอร์ชัน, สถานะ Build (Stable/BETA), Channel และ Git ปัจจุบัน
python3 main-all-os/updater.py --status

# เช็คอัปเดตในช่องปัจจุบัน (ค่าเริ่มต้น: stable)
python3 main-all-os/updater.py --check

# สลับไปรับ beta (บันทึกค่าลง config ของผู้ใช้) แล้วเช็คอัปเดต
python3 main-all-os/updater.py --channel beta --check

# สลับกลับมาใช้ stable
python3 main-all-os/updater.py --channel stable --check

# อัปเดตทันที (และ rebuild mac-os/NE_Scan.app บน macOS)
python3 main-all-os/updater.py --apply
```

### วิธีที่ 3: สคริปต์คลิกเดียวหรือตัวติดตั้ง `.dmg` / `.exe`
- **macOS (Git)**: `./mac-os/update_mac.sh`
- **Windows (Git)**: ดับเบิลคลิก `windows\update_windows.bat`
- **จาก GitHub Releases (`.dmg` / `.exe`)**: ดาวน์โหลดเวอร์ชันใหม่จาก [GitHub Releases](https://github.com/themoon-789/NE-Scan-Tools/releases) ตรวจ `SHA256SUMS.txt` แล้วเปิดใช้งาน (หากติด Gatekeeper/SmartScreen ให้คลิกขวา → Open บน macOS หรือ More info → Run anyway บน Windows)

---

## 🛠️ ส่วนที่ 2: การออก Release ใหม่ (ฝั่งผู้พัฒนา)

ดูขั้นตอนแบบละเอียดใน [CONTRIBUTING.md](../../CONTRIBUTING.md#versioning--releases):

1. **Bump เลขเวอร์ชันด้วยสคริปต์เดียว**
   ```bash
   python3 scripts/bump_version.py 2.7.0-beta.2026123001   # หรือ 2.7.0 สำหรับตัวจริง
   python3 scripts/bump_version.py --check
   ```
   *(สำหรับ beta สคริปต์จะข้าม `packaging/homebrew/ne-scan-tools.rb` ให้อัตโนมัติ)*

2. **ทดสอบและตรวจ Coverage 100% + Lint**
   ```bash
   cd main-all-os
   python3 tests/verify_coverage.py
   ```

3. **ส่งเป็น PR → รอ CI เขียว → Merge เข้า `main`**

4. **ติด Tag บน `main` แล้ว Push เพื่อสั่ง `release.yml`**
   ```bash
   git checkout main && git pull --ff-only origin main
   git tag -a v2.7.0-beta.2026123001 -m "NE_Scan v2.7.0-beta.2026123001"
   git push origin v2.7.0-beta.2026123001
   ```
   GitHub Actions จะรัน `bump_version.py --check "$TAG"`, สร้าง `.whl`, `.tar.gz`, `NE_Scan_v<ver>.dmg`, `NE_Scan_v<ver>.exe`, `sbom.cdx.json`, `SHA256SUMS.txt` และตั้งป้าย **Pre-release** อัตโนมัติหาก tag มี `-beta.` (โดยไม่ปล่อย PyPI/Homebrew จนกว่าจะเป็นตัวจริง)

---

## ❓ แก้ปัญหาที่พบบ่อย

| อาการ | วิธีแก้ |
|---|---|
| `พบไฟล์ที่แก้ไขค้างอยู่ (uncommitted changes)` | รัน `git status` แล้ว `git stash` หรือ `git commit` ก่อนอัปเดต |
| `Not a git repository` | ติดตั้งใหม่ด้วย `git clone` หรือดาวน์โหลด `.dmg`/`.exe` จาก GitHub Releases |
| `git pull --ff-only failed` | มี commit แยกสายในเครื่อง รัน `git status` / `git log` เพื่อตรวจ |
| `Untrusted repository owner / release author / git remote` | ตัวอัปเดตปฏิเสธแหล่งที่ไม่ได้มาจาก `themoon-789` หรือ `github-actions[bot]` บน repo ของเจ้าของ |
| Windows SmartScreen / macOS Gatekeeper เตือน | ตรวจ SHA-256 กับ `SHA256SUMS.txt` แล้วเลือก *More info → Run anyway* (Windows) หรือ *คลิกขวา → Open* (macOS) |
