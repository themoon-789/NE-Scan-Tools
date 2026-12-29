@echo off
echo Installing required packages...
pip install -r requirements.txt

echo.
echo Starting SCP Server...
python scp_server.py

pause