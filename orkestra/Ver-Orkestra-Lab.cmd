@echo off
setlocal
title Orkestra Net - Panel del expositor (mantener abierto)
curl.exe --noproxy "*" -fs --max-time 3 http://127.0.0.1:8765/api/map -o NUL && goto panel
py -3 -B "%~dp0tunel_vnrt.py" --background
:panel
echo Abriendo Orkestra. La sala de celulares se activa desde el panel.
py -3 -B "%~dp0orkestra_lab_runner.py" --abrir
if not errorlevel 1 exit /b
echo No se pudo iniciar el panel. Abriendo lab.html sin sala de celulares.
start "" "%~dp0lab.html"
pause
