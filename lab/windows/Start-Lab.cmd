@echo off
REM Double-click to start the Vigil Lab. Pass -Stop to stop it.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-Lab.ps1" %*
pause
