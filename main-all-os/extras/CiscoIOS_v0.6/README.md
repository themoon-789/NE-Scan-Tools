# Cisco IOS / IOS-XE Network Programming Toolkit

A Python CLI toolkit for automating baseline collection, inventory/license queries, storage checks, software management, file uploads, and connectivity monitoring across Cisco IOS and IOS-XE devices via SSH. Designed for network engineers to streamline device management at scale.

---

## Quick Start

1. Clone the repository and install dependencies:
    ```bash
    git clone <repository-url>
    cd CiscoIOS
    pip install -r requirements.txt
    ```
2. Configure credentials and device lists (see Configure section below).
3. Run the toolkit:
    ```bash
    python3 main.py
    ```

---

## Requirements

- Python 3.9+
- Install dependencies:

```bash
pip install -r requirements.txt
```

## Repository Structure

- `main.py` — Entry point. Presents interactive menus and launches tasks.
- `functions/` — Task modules (baseline, inventory, licenses, routing, monitoring, software, files, etc.).
- `utilities/tools.py` — Shared utilities for SSH, parsing, printing, device/session config.
- `config/` — JSON configs (SSH, sessions, paths, remote server, etc.).
- `information/` — Headers (UI banners), credentials, image metadata.
- `resources/` — Device IP list, baseline and deploy command lists.

## Configure

1) Credentials in `information/credential.json`

```json
{
  "credential": {"Username": "admin", "Password": "yourPass"},
  "enable": "yourEnablePassword"
}
```

2) SSH settings in `config/configSSH.json`

3) Session/thread limits in `config/configSessions.json`

4) Result folders in `config/resultPATH.json`

5) Remote server (for uploads) in `config/remoteServer.json`

6) Device targets in `resources/devices_ip.txt`
   - Add one IP per line. Use `#` or `!` to comment/skip.

7) Optional:
   - Baseline commands in `resources/baseline_commands.txt`
   - Deploy commands in `resources/deploy_commands.txt`

## Run

From the project root:

```bash
python3 main.py
```

Follow the menus:

- Devices
- Configuration
- Software Maintenance
- File Utilities
- Monitoring
- Support Utilities
- Setting

Most flows:

- Show banner header
- Load IPs from `resources/devices_ip.txt`
- Confirm prompt
- Initialize environment and credentials
- Execute task with SSH

## Common Tasks

- Collect Baseline: Configuration > Collect Baseline
- Export Running Config: Configuration > Export Configuration
- Display Software/License/Inventory/Storage: Devices menu
- Software Install/Activate/Commit/Clean: Software Maintenance menu
- Upload image/file, Check MD5: File Utilities menu
- Monitor ICMP/SSH/Telnet: Monitoring menu (AlwaysOn supported)
- Routing Table per VRF: Support Utilities > Check Routing

## Outputs

Results are written under the base path defined in `config/resultPATH.json`, grouped per device folder (e.g., `hostname_ip/`). File names are prefixed with `0{N}-...` where `N` is `shareCommon.file_version`.

## Menu Navigation

Main menu (keyboard shortcuts in brackets):

- Devices [1]
  - Display Software (Release, Bootvar, Mode, ROM, etc..) [1]
  - Display License (UDI, Type, Level, Status, etc..) [2]
  - Display Stack and Inventory (PID, Serial) [3]
  - Display Storage (Total, Used and Free) [4]
  - Display image files in flash: [5]
  - Return to main menu [r]
  - Quit [q]

- Configuration [2]
  - Collect Baseline [1]
  - Export Configuration [2]
  - Deploy [3]
  - Reload [4]
  - Return to main menu [r]
  - Quit [q]

- Software Maintenance [3]
  - Install & Activate [1]
  - Install [2]
  - Set default-image [3]
  - Activate [4]
  - Commit (upgrade-confirm) [5]
  - Remove unused software [6]
  - Return to main menu [r]
  - Quit [q]

- File Utilities [4]
  - Upload file [1]
  - Upload new image [2]
  - Delete file [3]
  - Check MD5 [4]
  - Check MD5 new image [5]
  - Return to main menu [r]
  - Quit [q]

- Monitoring [5]
  - ICMP [1] (currently not available)
  - SSH [2] (currently not available)
  - Telnet [3] (currently not available)
  - All Checking [4]
  - Return to main menu [r]
  - Quit [q]

- Support Utilities [6]
  - Check spanning-tree [1]
  - Check Routing [2]
  - Check Top3 processes CPU (Interval) [3]
  - Check BUM interface (Interval) [4]
  - Generate Tech-Support [5]
  - Return to main menu [r]
  - Quit [q]

- Setting [7]
  - Sessions Number (Threads) [1]
  - SSH configure [2] (coming soon)
  - Telnet configure [3] (coming soon)
  - Return to main menu [r]
  - Quit [q]

Other global entries:

- About [a] — Shows program information header.
- Help (Guide Menus) [h] — Shows menu guidance.
- Quit [q] — Exits the program.

## Notes

- Toolkit uses Paramiko for SSH and Rich for UI tables.
- `utilities/tools.py` centralizes most utilities (SSH, parsing, printing, and shared state via `shared_instanace_common`).
- Monitoring single-protocol checks (ICMP/SSH/Telnet) are currently disabled in code and will show a not-available message.

## Examples

Run from project root:

```bash
python3 main.py
```

Typical flows:

1) Collect Baseline (all devices from `resources/devices_ip.txt`)
   - Navigate: Configuration > Collect Baseline
   - Confirm the IP list when prompted
   - Outputs: baseline files under `Baseline/hostname_ip/`

2) Export Running Configuration
   - Navigate: Configuration > Export Configuration
   - Outputs: config files under `Baseline/hostname_ip/`

3) Show Software and Inventory
   - Navigate: Devices > Display Software
   - Navigate: Devices > Display Stack and Inventory

4) Upload a file to remote device
   - Navigate: File Utilities > Upload file
   - Prereq: Set remote server in `config/remoteServer.json` if using remote uploads

5) Check MD5 of a new image
   - Navigate: File Utilities > Check MD5 new image

6) Install and Activate new image
   - Navigate: Software Maintenance > Install & Activate
   - The tool will handle `install`, `activate`, and optionally `commit`

## Version and Changelog

- Current version: 0.1.0
  - Added comprehensive README with Menu Navigation, Examples, and Version info
  - Cleaned unused imports in select modules
  - Added organized `requirements.txt`

## Troubleshooting

- If authentication fails: verify `information/credential.json` and device reachability.
- If prompts don’t match: ensure device privilege level and terminal settings.
- For timeouts: increase `timeout` in `config/configSSH.json` or reduce session concurrency in `config/configSessions.json`.

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.

## Contributing

Contributions, issues, and feature requests are welcome! Please open an issue or submit a pull request.


## New Feature and inprovment Version 0.6(18092025)(Beta)
  • Increased reload delay after setting the boot variable for IOS devices (“reload in 1”)
  • Fixed an issue where IOS devices reloaded immediately when chaining connections