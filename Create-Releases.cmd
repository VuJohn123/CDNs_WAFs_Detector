@echo off
rem Double-click wrapper for Create-Releases.ps1 -- PowerShell's default
rem execution policy blocks running .ps1 scripts by double-click, so this
rem bypasses that for just this one invocation (doesn't change any
rem system-wide policy).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Create-Releases.ps1"
pause
