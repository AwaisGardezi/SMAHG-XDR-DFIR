@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
title SMAHG XDR-DFIR - Platform Launcher

cd /d "%~dp0"

set "PY=%~dp0.venv\Scripts\python.exe"
set "HOST=127.0.0.1"
set "PORT=8000"
set "URL=http://%HOST%:%PORT%/"
set "LOGDIR=%~dp0data\logs"
set "BACKEND_LOG=%LOGDIR%\backend.log"
set "REBUILD=0"
set "ADMIN_USER=smaHg_admin"

REM --- Optional flags -----------------------------------------------------
:parse_args
if "%~1"=="" goto :args_done
if /I "%~1"=="--rebuild" (
    set "REBUILD=1"
    shift
    goto :parse_args
)
echo  [WARN]  Unknown option ignored: %~1
shift
goto :parse_args
:args_done

echo.
echo  ============================================================
echo   SMAHG XDR-DFIR  -  One-click platform launcher
echo  ============================================================
echo.

REM --- 1. Python environment ---------------------------------------------
if not exist "%PY%" (
    where python >nul 2>&1
    if errorlevel 1 (
        echo  [ERROR] Python was not found on PATH.
        echo          Install Python 3.10+ and run this launcher again.
        goto :fail
    )
    echo  [INFO]  Virtual environment not found - creating it now...
    python -m venv "%~dp0.venv"
    if errorlevel 1 (
        echo  [ERROR] Could not create the virtual environment.
        goto :fail
    )
    echo  [INFO]  Installing backend dependencies - this can take several minutes...
    "%PY%" -m pip install --upgrade pip >nul 2>&1
    "%PY%" -m pip install -r "%~dp0backend\requirements.txt"
    if errorlevel 1 (
        echo  [ERROR] Backend dependency installation failed. See the output above.
        goto :fail
    )
    echo  [OK]    Python environment ready.
) else (
    echo  [OK]    Python environment found.
)

REM --- 2. Frontend build --------------------------------------------------
if not exist "%~dp0frontend\package.json" (
    echo  [ERROR] frontend\package.json is missing - the repository is incomplete.
    goto :fail
)

if not exist "%~dp0frontend\node_modules" (
    where npm >nul 2>&1
    if errorlevel 1 (
        echo  [ERROR] Node.js / npm was not found on PATH.
        echo          Install Node 20+ and run this launcher again.
        goto :fail
    )
    echo  [INFO]  Frontend dependencies not found - installing them now...
    pushd "%~dp0frontend" >nul
    if exist "package-lock.json" (
        call npm ci
    ) else (
        call npm install
    )
    set "NPM_RC=!ERRORLEVEL!"
    popd >nul
    if not "!NPM_RC!"=="0" (
        echo  [ERROR] Frontend dependency installation failed. See the output above.
        goto :fail
    )
    echo  [OK]    Frontend dependencies installed.
    set "REBUILD=1"
)

if not exist "%~dp0frontend\dist\index.html" set "REBUILD=1"

if "!REBUILD!"=="1" (
    where npm >nul 2>&1
    if errorlevel 1 (
        echo  [ERROR] Node.js / npm was not found on PATH.
        goto :fail
    )
    echo  [INFO]  Building the production frontend - this takes about a minute...
    pushd "%~dp0frontend" >nul
    if exist "dist" rd /s /q "dist" >nul 2>&1
    call npm run build
    set "BUILD_RC=!ERRORLEVEL!"
    popd >nul
    if not "!BUILD_RC!"=="0" (
        echo  [ERROR] Frontend build failed. See the output above.
        goto :fail
    )
    echo  [OK]    Production frontend built.
) else (
    echo  [OK]    Production frontend found.
)

REM --- 3. Free the port if a previous instance is still running ----------
set "OLD_PID="
for /f "tokens=5" %%p in ('netstat -ano ^| findstr /R /C:":%PORT% .*LISTENING"') do (
    if not "%%p"=="0" set "OLD_PID=%%p"
)
if defined OLD_PID (
    echo  [INFO]  Port %PORT% is in use by PID !OLD_PID! - stopping that instance...
    taskkill /PID !OLD_PID! /F >nul 2>&1
    ping -n 3 127.0.0.1 >nul
    echo  [OK]    Port freed.
)

REM --- 4. Start the backend (serves the API and the built frontend) -------
if not exist "%LOGDIR%" mkdir "%LOGDIR%" >nul 2>&1
echo  [INFO]  Starting backend at %URL% ...
echo          First startup warms the YARA cache and can take 20-40 seconds.
echo          Backend log: %BACKEND_LOG%
echo.

start "SMAHG Backend" /min cmd /c ""%PY%" -m uvicorn app.main:app --host %HOST% --port %PORT% --app-dir "%~dp0backend" >> "%BACKEND_LOG%" 2>&1"

REM --- 5. Wait for health -------------------------------------------------
echo  [INFO]  Waiting for the platform to become healthy...
set "READY="
for /L %%i in (1,1,120) do (
    if not defined READY (
        curl -s -o nul --max-time 2 "%URL%health" >nul 2>&1
        if not errorlevel 1 set "READY=1"
        if not defined READY (
            if %%i==20 echo          Still starting... check the backend if this continues.
            if %%i==60 echo          Still starting... the first YARA warm-up can be slow.
            ping -n 2 127.0.0.1 >nul
        )
    )
)

if not defined READY (
    echo.
    echo  [ERROR] Platform did not become healthy within 120 seconds.
    echo          Last backend log lines:
    echo  ------------------------------------------------------------
    powershell -NoProfile -Command "if (Test-Path -LiteralPath '%BACKEND_LOG%') { Get-Content -LiteralPath '%BACKEND_LOG%' -Tail 40 }"
    echo  ------------------------------------------------------------
    goto :fail
)

echo  [OK]    Platform is healthy.

REM --- 6. Open the browser ------------------------------------------------
if exist "%~dp0.env" (
    for /f "tokens=1,* delims==" %%a in ('findstr /B /C:"BOOTSTRAP_ADMIN_USERNAME=" "%~dp0.env" 2^>nul') do set "ADMIN_USER=%%b"
)

echo  [INFO]  Opening %URL%
start "" "%URL%"

echo.
echo  ============================================================
echo   Platform is running.
echo.
echo   Open:        %URL%
echo   Nexus graph: %URL%nexus
echo   Login:       %ADMIN_USER%
echo   Password:    your BOOTSTRAP_ADMIN_PASSWORD from .env
echo.
echo   Backend log: %BACKEND_LOG%
echo   To stop:     close the "SMAHG Backend" window, or run STOP_PLATFORM.bat.
echo  ============================================================
echo.
echo  Keep this window open, or press any key to close it.
pause >nul
exit /b 0

:fail
echo.
echo  [FAILED] The platform could not be started.
echo.
pause
exit /b 1

