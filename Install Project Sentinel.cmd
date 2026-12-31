@echo off
title Project Sentinel Setup
cd /d "%~dp0"
if not exist "scripts\setup.ps1" (
  echo.
  echo   Some files are missing. If you opened this from inside a ZIP file,
  echo   right-click the ZIP file, choose "Extract All", and start this file
  echo   again from the extracted folder.
  echo.
  pause
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "scripts\setup.ps1" %*
set "RESULT=%ERRORLEVEL%"
echo.
pause
exit /b %RESULT%
