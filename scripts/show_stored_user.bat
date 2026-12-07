@echo off
rem Double-click friendly: shows the stored X-Rite UAT user (Windows Credential Manager). Tokens are not printed.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0show_stored_user.ps1" %*
echo.
pause
