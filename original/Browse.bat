@echo off
rem Opens the sandboxed browser. Keep this window open while browsing;
rem close the browser (or press Ctrl+C here) to finish and scan downloads.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scan.ps1" -Browse %*
echo.
pause
