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
%PY% -c "import certifi" >nul 2>nul
if %errorlevel% neq 0 (
  echo Installing certifi for Strict TLS...
  %PY% -m pip install --upgrade "certifi>=2024.8.30"
)
echo.
pause
