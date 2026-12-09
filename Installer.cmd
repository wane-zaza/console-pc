@echo off
title Monitoring PC
if not exist "%~dp0install\installer.ps1" (
  echo.
  echo   Extrais d'abord tout le zip : clic droit, Extraire tout, puis relance Installer.cmd
  echo.
  pause
  exit /b 1
)
echo.
echo   Installation de Monitoring PC
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install\installer.ps1"
pause
