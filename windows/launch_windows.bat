@echo off
chcp 65001 >nul
cd /d "%~dp0..\main-all-os"

where py >nul 2>nul
if %errorlevel%==0 (
  set PY=py -3
) else (
  set PY=python
)

echo ==============================================
echo   NE_Scan v2.7.0-beta.2026123001 [BETA] — All-OS Edition (Windows)
echo ==============================================
echo   [1] Desktop Web UI (แนะนำ)
echo   [2] Terminal Interactive CLI
echo.
set /p CHOICE="เลือกโหมด [1/2] (Enter = 1): "
if "%CHOICE%"=="2" (
  %PY% app_launcher.py --cli
) else (
  %PY% app_launcher.py
)
pause
