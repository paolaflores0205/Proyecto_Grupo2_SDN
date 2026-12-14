@echo off
setlocal
title Ajustar sandbox de Codex en H3
echo Carga un perfil Ubuntu limitado al ayudante privado de Codex.
echo Mantiene la restriccion global de AppArmor y la red SDN.
echo Escriba la clave sudo de ubuntu solo en esta ventana.
ssh.exe -tt -o ConnectTimeout=8 -o StrictHostKeyChecking=yes -J ubuntu@10.20.12.231 ubuntu@192.168.0.23 "sudo systemd-run --scope --quiet --unit=sdn-codex-sandbox-instalar -p CPUQuota=20%% -p MemoryMax=480M /usr/bin/python3 /home/ubuntu/sdn-codex-preparacion/fix_sandbox_h3.py --apply"
if errorlevel 1 goto error
echo.
echo Sandbox verificado. Cada persona puede iniciar su sesion de Codex.
pause
exit /b 0
:error
echo.
echo El ajuste no se completo. Conserve el error para revisarlo.
pause
exit /b 1
