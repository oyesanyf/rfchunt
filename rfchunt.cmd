@echo off
setlocal enabledelayedexpansion
set "SCRIPT_DIR=%~dp0"
set "PY_BIN="

if defined RFCHUNT_PYTHON (
    if exist "%RFCHUNT_PYTHON%" set "PY_BIN=%RFCHUNT_PYTHON%"
)
if not defined PY_BIN (
    if exist "%SCRIPT_DIR%.venv\Scripts\python.exe" set "PY_BIN=%SCRIPT_DIR%.venv\Scripts\python.exe"
)
if not defined PY_BIN (
    for /f "delims=" %%P in ('where python.exe 2^>nul') do (
        if not defined PY_BIN (
            echo %%P | findstr /i "WindowsApps" >nul
            if errorlevel 1 set "PY_BIN=%%P"
        )
    )
)
if not defined PY_BIN (
    if exist "%LOCALAPPDATA%\Python" (
        for /d %%D in ("%LOCALAPPDATA%\Python\pythoncore-*") do (
            if not defined PY_BIN (
                if exist "%%~fD\python.exe" set "PY_BIN=%%~fD\python.exe"
            )
        )
    )
)
if not defined PY_BIN (
    for /f "delims=" %%P in ('where py.exe 2^>nul') do (
        if not defined PY_BIN set "PY_BIN=%%P"
    )
)

if not defined PY_BIN (
    echo [!] RFCHunt standalone launcher could not find Python 3.11+. Set RFCHUNT_PYTHON or install Python. 1>&2
    exit /b 1
)

if not defined RFCHUNT_STANDALONE set "RFCHUNT_STANDALONE=1"
"%PY_BIN%" -u "%SCRIPT_DIR%rfc_hunt_swarm.py" %*
exit /b %ERRORLEVEL%
