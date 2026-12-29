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
echo   NE_Scan Updater (Git / GitHub)
echo ==============================================
%PY% updater.py --apply
echo.
pause
