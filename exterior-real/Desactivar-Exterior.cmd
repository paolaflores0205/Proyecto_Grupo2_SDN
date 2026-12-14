@echo off
setlocal
title Desactivar acceso exterior real - VNRT
echo Cierra primero la ventana que mantiene activo wifi_exterior.py.
ssh.exe -tt -o ConnectTimeout=6 -o StrictHostKeyChecking=yes -J ubuntu@10.20.12.231 ubuntu@192.168.0.20 "sudo /usr/bin/python3 /home/ubuntu/g2-exterior-real-20261213/uninstall_exterior.py app --apply"
if errorlevel 1 goto error
ssh.exe -tt -o ConnectTimeout=6 -o StrictHostKeyChecking=yes -J ubuntu@10.20.12.231 ubuntu@192.168.0.24 "sudo /usr/bin/python3 /home/ubuntu/g2-exterior-real-20261213/uninstall_exterior.py h4 --apply"
if errorlevel 1 goto error
ssh.exe -tt -o ConnectTimeout=6 -o StrictHostKeyChecking=yes -J ubuntu@10.20.12.231 ubuntu@192.168.0.25 "sudo /usr/bin/python3 /home/ubuntu/g2-exterior-real-20261213/uninstall_exterior.py h5 --apply"
if errorlevel 1 goto error
ssh.exe -tt -o ConnectTimeout=6 -o StrictHostKeyChecking=yes ubuntu@10.20.12.231 "sudo /usr/bin/python3 /home/ubuntu/g2-exterior-real-20261213/uninstall_exterior.py gw --apply"
if errorlevel 1 goto error
echo Acceso exterior desactivado. Se conservaron los respaldos y la auditoria.
pause
exit /b
:error
echo No se completo la desactivacion. Conserva la salida para revisarla.
pause
exit /b 1
