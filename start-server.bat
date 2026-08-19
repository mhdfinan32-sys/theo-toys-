@echo off
title LumiPlay Toys - Local Backend Server
color 0A
echo ========================================================
echo   LumiPlay Toys - Starting Local Backend REST Server
echo ========================================================
echo.

where node >nul 2>nul
if %errorlevel% equ 0 (
    echo [INFO] Node.js found. Starting Node.js backend server...
    node server.js
) else (
    echo [INFO] Node.js not in PATH. Starting native PowerShell backend server...
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0server.ps1"
)

pause
