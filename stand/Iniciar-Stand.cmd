@echo off
setlocal
py -3 -B "%~dp0stand.py" --start
if errorlevel 1 goto fin
start "" "http://127.0.0.1:58605/"
:fin
pause
