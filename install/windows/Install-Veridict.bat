@echo off
rem Veridict installer (Windows). No admin rights. Safe to re-run.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-Veridict.ps1"
pause
