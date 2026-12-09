@echo off
title Monitoring PC
copy /y "%~dp0install\desinstaller.ps1" "%TEMP%\console-pc-desinstaller.ps1" >nul
set "CONSOLE_PC=%~dp0."
cd /d "%TEMP%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%TEMP%\console-pc-desinstaller.ps1" -Dest "%CONSOLE_PC%" & pause & exit
