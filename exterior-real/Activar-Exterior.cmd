@echo off
setlocal
title Activar acceso exterior real - VNRT
echo Este instalador prepara gw, h4, h5 y app. Las claves sudo se escriben solo aqui.
echo El Portal se reinicia al final para cargar el acceso exterior.
ssh.exe -tt -o ConnectTimeout=6 -o StrictHostKeyChecking=yes ubuntu@10.20.12.231 "sudo /usr/bin/python3 /home/ubuntu/g2-exterior-real-20261213/install_exterior.py gw --apply"
if errorlevel 1 goto error
ssh.exe -tt -o ConnectTimeout=6 -o StrictHostKeyChecking=yes -J ubuntu@10.20.12.231 ubuntu@192.168.0.24 "sudo /usr/bin/python3 /home/ubuntu/g2-exterior-real-20261213/install_exterior.py h4 --apply"
if errorlevel 1 goto error
ssh.exe -tt -o ConnectTimeout=6 -o StrictHostKeyChecking=yes -J ubuntu@10.20.12.231 ubuntu@192.168.0.25 "sudo /usr/bin/python3 /home/ubuntu/g2-exterior-real-20261213/install_exterior.py h5 --apply"
if errorlevel 1 goto error
ssh.exe -tt -o ConnectTimeout=6 -o StrictHostKeyChecking=yes -J ubuntu@10.20.12.231 ubuntu@192.168.0.20 "sudo /usr/bin/python3 /home/ubuntu/g2-exterior-real-20261213/install_exterior.py app --apply"
if errorlevel 1 goto error
pushd "%~dp0"
py -3 -B wifi_exterior.py
popd
pause
exit /b
:error
echo No se completo la instalacion. Conserva esta salida para revisar el error.
pause
exit /b 1
