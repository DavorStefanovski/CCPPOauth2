@echo off
rem Double-click friendly: forgets the stored X-Rite UAT session (Windows Credential Manager).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0forget_stored_user.ps1" %*
echo.
pause
