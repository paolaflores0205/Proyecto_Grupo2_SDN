@echo off
setlocal
title Preparar desarrollo compartido en H3
echo Crea cuentas de desarrollo limitadas en H3. No modifica la red SDN.
echo La clave sudo de ubuntu se escribe solo en esta ventana.
echo Mantenga esta ventana abierta hasta ver el resultado.
ssh.exe -tt -o ConnectTimeout=8 -o StrictHostKeyChecking=yes -J ubuntu@10.20.12.231 ubuntu@192.168.0.23 "sudo systemd-run --scope --quiet --unit=sdn-codex-instalar -p CPUQuota=20%% -p MemoryMax=480M /usr/bin/python3 /home/ubuntu/sdn-codex-preparacion/install_h3.py --apply"
if errorlevel 1 goto error
echo.
echo Instalacion completada. Falta iniciar sesion personal en Codex.
pause
exit /b 0
:error
echo.
echo No se completo la instalacion. Conserve el error para revisarlo.
echo No vuelva a iniciar la instalacion si la salida indica que ya esta instalada.
pause
exit /b 1
