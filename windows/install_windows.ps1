# NE_Scan Windows Shortcut Installer (Desktop + Start Menu)
$ErrorActionPreference = "Stop"

$WinDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $WinDir
$CoreDir = Join-Path $RepoRoot "main-all-os"
$GuiVbs = Join-Path $WinDir "launch_gui_windows.vbs"
$CliBat = Join-Path $WinDir "launch_windows.bat"

$PyCmd = Get-Command py -ErrorAction SilentlyContinue
if (-not $PyCmd) { $PyCmd = Get-Command python -ErrorAction SilentlyContinue }
if ($PyCmd) {
    try {
        & $PyCmd.Source -c "import PySide6, certifi" 2>$null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "Installing PySide6 and certifi..." -ForegroundColor Cyan
            & $PyCmd.Source -m pip install --upgrade "PySide6>=6.7" "certifi>=2024.8.30"
        }
    } catch {}
}

$WshShell = New-Object -ComObject WScript.Shell
$Targets = @(
    [Environment]::GetFolderPath("Desktop"),
    (Join-Path ([Environment]::GetFolderPath("Programs")) "NE_Scan")
)

foreach ($Dir in $Targets) {
    if (-not (Test-Path $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }

    $GuiLink = $WshShell.CreateShortcut((Join-Path $Dir "NE_Scan.lnk"))
    $GuiLink.TargetPath = "wscript.exe"
    $GuiLink.Arguments = "`"$GuiVbs`""
    $GuiLink.WorkingDirectory = $CoreDir
    $GuiLink.Description = "NE_Scan Standalone Native Desktop App"
    $GuiLink.Save()

    $CliLink = $WshShell.CreateShortcut((Join-Path $Dir "NE_Scan CLI.lnk"))
    $CliLink.TargetPath = $CliBat
    $CliLink.WorkingDirectory = $CoreDir
    $CliLink.Description = "NE_Scan Interactive Terminal CLI"
    $CliLink.Save()
}

Write-Host "✅ สร้าง Shortcut เรียบร้อยแล้วที่ Desktop และ Start Menu (NE_Scan / NE_Scan CLI)" -ForegroundColor Green
