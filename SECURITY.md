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
- **Zero External Core CLI Dependencies**: Core scanners, `ne_toolkit/`, and CLI run exclusively on the Python 3.11+ Standard Library, minimizing supply-chain attack surface.
- **Standalone Native Desktop App (No HTTP Server)**: `ne_scan_desktop.py` / `ne_desktop/` runs strictly as a native Qt 6 (`PySide6`) desktop application — zero embedded HTTP listener, zero browser launches, and strict `os.path.realpath` guards on input/output/TFTP paths plus loopback-only listen validation for collectors.
- **Path Traversal Protection**: File loaders, exporters, report viewers, and TFTP serving validate paths strictly with `os.path.realpath` and `os.path.commonpath`.
- **Owner-Locked Updates**: `updater.py` validates `ALLOWED_OWNER = "themoon-789"` against the repository owner, GitHub Release author, and `origin` remote URL, and only performs fast-forward (`--ff-only`) pulls on clean git working trees.
- **Sensitive File Protection**: `.gitignore` and CI secret guards block `credential.json`, `remoteServer.json`, `devices_ip.txt`, `*.pem`, `*.log`, and raw scan outputs from entering Git history.
- **Supply Chain Integrity**: GitHub Releases include `SHA256SUMS.txt` and a CycloneDX SBOM (`sbom.cdx.json`).

## Reporting a Vulnerability
Please **do not** open a public issue for security vulnerabilities.
Report privately through **GitHub Security Advisories** (`Security` tab → `Report a vulnerability`) on `themoon-789/NE-Scan-Tools`. Include reproduction steps, affected version, and suggested impact/fix.
