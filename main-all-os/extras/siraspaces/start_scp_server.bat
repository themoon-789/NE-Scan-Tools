@echo off
cd /d "%~dp0"
echo Installing required packages...
pip install -r requirements.txt

echo.
echo Starting SCP Server...
echo Tip: Set SIRASPACES_PASSWORD or pass --password to configure credentials (otherwise a random password is generated).
python scp_server.py %*

pause