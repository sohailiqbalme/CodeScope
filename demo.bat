@echo off
rem Run demo.py with the local analysis tools, or serve the React build via codescope.
rem Forward command-line options and preserve the Python exit code for callers.
setlocal
pushd "%~dp0" || exit /b 1
set "PATH=%CD%\.venv\Scripts;%CD%\.venv\semgrep\Scripts;%PATH%"
set "PYTHONUTF8=1"
set "SEMGREP_SEND_METRICS=off"
set "TRIVY_SKIP_CHECK_UPDATE=true"
if /i "%~1"=="serve" (
    ".venv\Scripts\python.exe" -m codescope serve --port 8000
) else (
    ".venv\Scripts\python.exe" demo.py %*
)
set "result=%errorlevel%"
popd
exit /b %result%
