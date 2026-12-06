@echo off
setlocal EnableDelayedExpansion
chcp 65001 >nul
title SMAHG XDR-DFIR - Stop Platform

set "PORT=8000"
set "FOUND="

for /f "tokens=5" %%p in ('netstat -ano ^| findstr /r /c:":%PORT% .* LISTENING"') do (
    set "FOUND=1"
    echo  Stopping platform process PID %%p ...
    taskkill /PID %%p /F >nul 2>&1
)

if defined FOUND (
    echo  Platform stopped.
) else (
    echo  No running platform was found on port %PORT%.
)

timeout /t 2 /nobreak >nul
exit /b 0
