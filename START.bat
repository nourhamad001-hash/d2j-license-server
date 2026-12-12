@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 goto use_py
where python >nul 2>nul
if not errorlevel 1 goto use_python
echo Python was not found. Install Python 3.10 or later, then run START.bat again.
goto done
:use_py
py -3 "%~dp0launch.py"
goto done
:use_python
python "%~dp0launch.py"
:done
echo.
pause
