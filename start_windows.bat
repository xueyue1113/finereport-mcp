@echo off
chcp 65001 >nul
setlocal

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [finereport-mcp] Creating virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create .venv. Please ensure Python 3.10+ is installed.
        pause
        exit /b 1
    )
)

echo [finereport-mcp] Installing package in editable mode...
".venv\Scripts\python.exe" -m pip install -e . --quiet
if errorlevel 1 (
    echo [ERROR] pip install -e . failed.
    pause
    exit /b 1
)

echo [finereport-mcp] Starting server on http://127.0.0.1:8000 ...
".venv\Scripts\finereport-mcp.exe" serve --host 127.0.0.1 --port 8000
pause
