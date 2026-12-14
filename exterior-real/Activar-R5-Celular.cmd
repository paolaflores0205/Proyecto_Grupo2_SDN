@echo off
setlocal
title Preparar prueba real R5 desde el celular
echo Se prepara una entrada HTTP de ensayo y una firma limitada al telefono.
echo Escribe las claves sudo solo en estas terminales SSH.
ssh.exe -tt -o ConnectTimeout=6 -o StrictHostKeyChecking=yes ubuntu@10.20.12.231 "sudo /usr/bin/python3 /home/ubuntu/g2-exterior-real-20261213/install_r5_celular.py gw --apply"
if errorlevel 1 goto error
ssh.exe -tt -o ConnectTimeout=6 -o StrictHostKeyChecking=yes -J ubuntu@10.20.12.231 ubuntu@192.168.0.30 "sudo /usr/bin/python3 /home/ubuntu/g2-exterior-real-20261213/install_r5_celular.py ids --apply"
if errorlevel 1 goto error
echo Prueba disponible durante 15 minutos para el telefono 192.168.137.182.
echo Mantener esta ventana abierta. Ctrl+C termina el ensayo y retira sus permisos.
py -3 -B "%~dp0r5_celular.py" preparar --client-ip 192.168.137.182 --seconds 900
pause
exit /b
:error
echo No se completo la preparacion. Conserva esta salida para revisar el error.
pause
exit /b 1
