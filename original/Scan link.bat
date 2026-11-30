@echo off
rem Asks for a link and checks it in the sandbox.
set /p "URL=Paste the suspicious link and press Enter: "
if "%URL%"=="" exit /b
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scan.ps1" "%URL%"
echo.
pause
