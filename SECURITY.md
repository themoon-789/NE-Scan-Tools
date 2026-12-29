# Security Policy

## Authorized Use Only
NE_Scan is built strictly for **authorized network administration, auditing, and defensive security assessment**. Never scan or connect to networks or devices without explicit written permission.

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.6.x` | ✅ Active |
| `2.5.x` | ⚠️ Security fixes only |
| `< 2.5` | ❌ End of life |

## Built-in Security Controls
- **Zero External Core Dependencies**: Core scanners and Web UI run exclusively on the Python 3.11+ Standard Library, minimizing supply-chain attack surface.
- **Local-Only Web UI**: `ne_scan_gui.py` binds strictly to `127.0.0.1` and enforces a per-session CSRF token (`X-NEScan-Token`) on every `POST /api/*` request.
- **Path Traversal Protection**: Generated report serving (`/files/*`) restricts reads strictly to `OUTPUT_DIR`.
- **Owner-Locked Updates**: `updater.py` validates `ALLOWED_OWNER = "themoon-789"` against the repository owner, GitHub Release author, and `origin` remote URL, and only performs fast-forward (`--ff-only`) pulls on clean git working trees.
- **Sensitive File Protection**: `.gitignore` and CI secret guards block `credential.json`, `remoteServer.json`, `devices_ip.txt`, `*.pem`, `*.log`, and raw scan outputs from entering Git history.
- **Supply Chain Integrity**: GitHub Releases include `SHA256SUMS.txt` and a CycloneDX SBOM (`sbom.cdx.json`).

## Reporting a Vulnerability
Please **do not** open a public issue for security vulnerabilities.
Report privately through **GitHub Security Advisories** (`Security` tab → `Report a vulnerability`) on `themoon-789/NE-Scan-Tools`. Include reproduction steps, affected version, and suggested impact/fix.
