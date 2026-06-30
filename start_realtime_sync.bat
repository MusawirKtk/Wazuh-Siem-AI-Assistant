@echo off
REM SOC Assistant - Real-Time Alert Sync (API-Based)
REM This script starts continuous alert synchronization from Wazuh API

echo ========================================
echo SOC Assistant - Real-Time Alert Sync
echo ========================================
echo.
echo Starting real-time alert synchronization from Wazuh API...
echo Sync interval: 30 seconds
echo Press Ctrl+C to stop
echo.

cd /d "%~dp0"

REM Activate virtual environment if it exists
if exist .venv\Scripts\activate.bat (
    call .venv\Scripts\activate.bat
) else if exist venv\Scripts\activate.bat (
    call venv\Scripts\activate.bat
)

REM Start real-time sync
python manage.py sync_wazuh_alerts --interval 30

pause
