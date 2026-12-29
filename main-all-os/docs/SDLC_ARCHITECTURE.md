# 🏛️ NE_Scan — Enterprise DevSecOps SDLC & Open-Core Architecture Blueprint

เอกสารนี้เป็นพิมพ์เขียวหลักของ **NE_Scan** สำหรับการพัฒนาแบบ **Solo Developer + AI** ที่มุ่งสู่มาตรฐาน **Commercial / Enterprise Portfolio** ด้วยแนวทาง **Lean Enterprise DevSecOps**

---

## 1. วงจรชีวิตการพัฒนา (Enterprise DevSecOps SDLC)

```mermaid
flowchart LR
    A["1. Plan & Issue\n(Roadmap / SemVer)"] --> B["2. Branch & Code\n(feat/*, fix/* + AI)"]
    B --> C["3. Local Gates\n(unittest + 100% cov)"]
    C --> D["4. Pull Request\n(PR Template)"]
    D --> E["5. GitHub Actions CI\n(3 OS × 3 Python + Ruff\n+ Bandit + Secret Guard\n+ macOS .app Build)"]
    E -->|"Pass"| F["6. Merge → main\n(Ruleset Protected)"]
    F --> G["7. Tag vX.Y.Z\n(Release Workflow)"]
    G --> H["8. Artifacts\n(.whl, .tar.gz, .dmg,\nSBOM, SHA256SUMS)"]
    H --> I["9. Distribute\n(GitHub Release · PyPI · Homebrew)"]
    I --> J["10. Owner-Locked Update\n(updater.py → themoon-789)"]
```

### กฎเหล็ก (Quality & Security Gates)
1. **Branch + PR + CI** — งานใหม่แตก branch (`feat/*`, `fix/*`, `docs/*`) แล้วเปิด PR ให้ CI ตรวจผ่านก่อน merge เข้า `main` (เปิดสิทธิ์ Admin bypass เฉพาะ `themoon-789` เผื่อกรณีฉุกเฉิน)
2. **100% Function Coverage Gate** — `tests/verify_coverage.py` ตรวจด้วย AST + `sys.settrace` บน **Ubuntu, macOS และ Windows** ข้าม Python `3.11`, `3.12`, `3.13`
3. **SAST & Secret Guard** — ทุก PR ผ่าน `ruff`, `bandit` และสแกนกัน `credential.json` / `*.pem` / private key หลุดขึ้น Git
4. **Supply Chain Transparency** — ทุก Release สร้าง `sbom.cdx.json` (CycloneDX 1.5) และ `SHA256SUMS.txt` อัตโนมัติ

---

## 2. นโยบายภาษาและ Dependencies (Python 3.11+ Zero-Dep Core)

| เลเยอร์ | เทคโนโลยี | เหตุผล |
|---|---|---|
| **Core Runtime** | **Python 3.11+ Standard Library** (`asyncio`, `tomllib`, `sqlite3`, `ipaddress`, `http.server`) | พัฒนาไว, Ecosystem ด้าน Network/Cisco แข็งแรงที่สุด, Attack Surface ต่ำสุด, รันได้ทุก OS โดยไม่ต้องติดตั้ง pip package |
| **Optional Extras** | `paramiko`, `scp`, `rich`, `questionary`, `ping3` | โหลดแบบ Lazy เฉพาะเมื่อเปิด `extras/CiscoIOS_v0.6` หรือ `extras/siraspaces` |
| **Dev / CI Toolchain** | `ruff`, `bandit`, `mypy`, `build` | ติดตั้งเฉพาะตอนพัฒนาและใน GitHub Actions — ไม่ปนเข้า Core Runtime |

> **เมื่อไหร่ควรพิจารณา Go / Rust?** เฉพาะกรณีต้องสแกนระดับ `/16`–`/8` แบบความเร็วสูงระดับล้าน PPS หรือแจกเป็น Single Static Binary โดยไม่มี Python เลย (สามารถต่อเป็น optional sidecar ในอนาคตได้โดยไม่รื้อ Core Python)

---

## 3. สถาปัตยกรรม Open-Core (MIT Portfolio + Future Pro Plugins)

- **Public Core Repo (`themoon-789/NE-Scan-Tools`, MIT License)**:
  - Host Discovery, Port Scan, Basic Vuln Scan, Topology Mapper, IP/MAC/OUI Lookup, Local Web Dashboard, Cisco Toolkit พื้นฐาน, Git Updater
- **Future Private Pro Repo (`ne-scan-pro`, Commercial License)**:
  - ออกแบบ **Plugin Boundary** ใน v3.0 เพื่อให้โมดูลเชิงพาณิชย์เสียบเข้า Core ได้โดยไม่แก้โค้ด Core:
    - Enterprise Executive PDF/Compliance Reports (ISO 27001 / NIST / CIS)
    - Scheduled Multi-Site Scanning + Alerting (Slack / Teams / Telegram / Webhook)
    - Multi-Vendor Config Backup Diff & Automated IOS-XE CVE Matching
    - Team RBAC / Centralized Asset Inventory Server

---

## 4. กลยุทธ์การแจกจ่าย (Zero-Cert Cost Strategy)

เลี่ยงค่า Apple Developer (\$99/ปี) และ Windows Code Signing Cert ในช่วงแรกด้วย 3 ช่องทางหลัก:
1. **GitHub Releases** — แนบ `.whl`, `.tar.gz`, `.dmg`, `sbom.cdx.json`, `SHA256SUMS.txt` อัตโนมัติทุกครั้งที่ push tag `v*`
2. **PyPI Trusted Publishing (OIDC)** — เมื่อพร้อมเปิด ให้สร้างโปรเจกต์ `ne-scan-tools` บน PyPI + ผูก GitHub OIDC แล้วตั้ง Repository Variable `ENABLE_PYPI_PUBLISH = true` → ผู้ใช้ติดตั้งได้ด้วย `pip install ne-scan-tools` แล้วรัน `ne-scan`
3. **Homebrew Tap (`themoon-789/homebrew-tap`)** — ใช้ template ที่ [packaging/homebrew/ne-scan-tools.rb](../../packaging/homebrew/ne-scan-tools.rb) อัปเดต `url` + `sha256` จาก Release → ผู้ใช้ macOS ติดตั้งได้ด้วย `brew install themoon-789/tap/ne-scan-tools`

---

## 5. แผนงานระยะถัดไป (Master Roadmap)

| Phase / Version | เป้าหมาย | สถานะ |
|---|---|---|
| **Phase 1 — `v2.6.0`** | **DevSecOps Foundation**: `pyproject.toml`, GitHub Actions CI/Release, Multi-OS Matrix, Ruff, Bandit, Secret Guard, SBOM, SHA-256, `CHANGELOG`/`SECURITY`/`CONTRIBUTING`, PyPI & Homebrew templates | 🔄 กำลังส่งมอบ |
| **Phase 2 — `v3.0-alpha`** | Refactor โค้ดเป็น `ne_scan/` package, รวม Discovery/ARP/OS engine จุดเดียว, เพิ่ม `sqlite3` Asset & Scan History DB + Plugin Interface สำหรับ Open-Core | ⏳ ถัดไป |
| **Phase 3 — `v3.0-beta`** | `asyncio` Scanner, IPv6 Neighbor Discovery (NDP), ARP Spoofing / MAC Flapping Alert, TOML Scan Profiles (`tomllib`), Webhook Alerts | ⏳ แผนถัดไป |
| **Phase 4 — `v3.0 GA`** | Local Web App Dashboard โฉมใหม่ (แยก HTML/CSS/JS, กราฟแนวโน้ม CVE, Light/Dark mode, Export HTML/PDF) + Launch PyPI & Homebrew Tap | ⏳ แผนถัดไป |
