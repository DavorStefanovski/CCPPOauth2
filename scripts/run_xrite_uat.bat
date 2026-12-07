@echo off
rem Double-click friendly launcher for the X-Rite UAT login. Keeps the window open so you can read the output.
rem   run_xrite_uat.bat            show the current user (browser login only if there is no stored session)
rem   run_xrite_uat.bat -Logout    forget the stored session
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_xrite_uat.ps1" %*
echo.
echo Exited with code %ERRORLEVEL%.
pause
