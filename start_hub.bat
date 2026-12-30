@echo off
rem Start Open MCP Hub (workbench 127.0.0.1:8765) and optionally the outbound tunnel.
rem Keep the minimized window(s) open while the service is needed.
rem To enable the tunnel, set MCPHUB_ENABLE_TUNNEL=1 before running this script.
cd /d "%~dp0"
if "%MCPHUB_PYTHON%"=="" set "MCPHUB_PYTHON=python"
start "Open MCP Hub" /min "%MCPHUB_PYTHON%" -u server\main.py
if "%MCPHUB_ENABLE_TUNNEL%"=="1" (
  timeout /t 3 /nobreak >nul
  start "Open MCP Hub Tunnel" /min "%MCPHUB_PYTHON%" -u tunnel.py
)
echo Workbench: http://127.0.0.1:8765/admin/
echo Keep the minimized window(s) open.
pause
