# NE_Scan Windows Shortcut Installer (Desktop + Start Menu)
$ErrorActionPreference = "Stop"

$WinDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $WinDir
$CoreDir = Join-Path $RepoRoot "main-all-os"
$GuiVbs = Join-Path $WinDir "launch_gui_windows.vbs"
$CliBat = Join-Path $WinDir "launch_windows.bat"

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
    $GuiLink.Description = "NE_Scan Desktop Web UI"
    $GuiLink.Save()

    $CliLink = $WshShell.CreateShortcut((Join-Path $Dir "NE_Scan CLI.lnk"))
    $CliLink.TargetPath = $CliBat
    $CliLink.WorkingDirectory = $CoreDir
    $CliLink.Description = "NE_Scan Interactive Terminal CLI"
    $CliLink.Save()
}

Write-Host "✅ สร้าง Shortcut เรียบร้อยแล้วที่ Desktop และ Start Menu (NE_Scan / NE_Scan CLI)" -ForegroundColor Green
