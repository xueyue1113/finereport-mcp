@echo off
chcp 65001 >nul
setlocal

cd /d "%~dp0"

set "PY=python"
if exist ".venv\Scripts\python.exe" (
    set "PY=.venv\Scripts\python.exe"
) else if exist "..\fr-ai-gateway\.venv\Scripts\python.exe" (
    set "PY=..\fr-ai-gateway\.venv\Scripts\python.exe"
)

set "PYTHONPATH=%~dp0"

echo [1/2] Running offline core unit tests (no FineReport required)...
"%PY%" tests\test_core_unit.py
if errorlevel 1 (
    echo [FAIL] Offline unit tests failed!
    pause
    exit /b 1
)

echo.
echo [2/2] Checking if live gateway (127.0.0.1:8000) and FineReport (127.0.0.1:8075) are reachable...
"%PY%" -c "import socket, sys; ok = all(socket.socket().connect_ex(('127.0.0.1', p)) == 0 for p in (8000, 8075)); sys.exit(0 if ok else 1)"
if errorlevel 1 (
    echo [SKIP] Live gateway (8000) or FineReport (8075) not reachable; skipping tests\test_live_fr.py.
    echo [DONE] Offline unit tests PASSED.
    pause
    exit /b 0
)

echo Running live FineReport acceptance ^& red-team suite...
"%PY%" tests\test_live_fr.py
if errorlevel 1 (
    echo [FAIL] Live FineReport tests failed!
    pause
    exit /b 1
)

echo [DONE] All offline and live tests PASSED.
pause
