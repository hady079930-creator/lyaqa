@echo off
cd /d "%~dp0"
set PY=
py --version >nul 2>nul && set PY=py
if "%PY%"=="" python --version >nul 2>nul && set PY=python
if "%PY%"=="" (
  echo Python is not installed or not ready. Open Command Prompt and type: py install
  start https://www.python.org/downloads/
  pause
  exit /b
)
echo Installing requirements, please wait...
%PY% -m pip install -r requirements.txt -q
start "" /min cmd /c "timeout /t 4 >nul && start http://127.0.0.1:8000"
echo.
echo Lyaqa is running. Do NOT close this window. Close it to stop the site.
%PY% -m uvicorn main:app
pause
