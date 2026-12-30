# NE_Scan 2027 Antigravity Theme Plugin

This directory provides an installable Antigravity UI Theme plugin matching the NE_Scan 2027 **Obsidian Telemetry (Dark)** and **Porcelain Precision (Light)** palettes.

## Important Note on Antigravity Workspace Theme Behavior

Antigravity loads UI themes **only from enabled global user plugins** under `~/.gemini/config/plugins/` — workspace `.agents/` directories do **not** auto-load or auto-switch the Antigravity UI theme on the user's behalf.

## Optional Manual Installation

To install the matching NE_Scan 2027 theme in your local Antigravity client:

```bash
mkdir -p ~/.gemini/config/plugins
cp -R .agents/themes/ne-scan-2027 ~/.gemini/config/plugins/ne-scan-2027
```

Then open **Settings → Appearance → Preset** (or the **Themes** view) and click **Apply** on **NE_Scan 2027 Obsidian Telemetry** (Dark) or **NE_Scan 2027 Porcelain Precision** (Light).
