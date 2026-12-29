@echo off
setlocal DisableDelayedExpansion
cd /d "%SystemRoot%" || exit /b 1
py -3 -I "%~dp0arbiter_ai.py"
if errorlevel 1 (
  echo Check that Python 3.10 or newer with Tk is installed and arbiter_ai.py is beside this launcher.
  pause
  exit /b 1
)
