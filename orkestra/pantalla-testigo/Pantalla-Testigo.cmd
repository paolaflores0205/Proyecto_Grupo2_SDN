@echo off
REM Lanza la pantalla testigo R3 en Windows usando Git Bash.
REM Requiere Git for Windows (trae ssh + bash) y la llave SSH del lab.
setlocal
set "HERE=%~dp0"

REM 1) bash en el PATH
where bash >nul 2>nul
if %errorlevel%==0 (
  bash "%HERE%pantalla_testigo.sh" %*
  goto :fin
)

REM 2) rutas tipicas de Git for Windows
if exist "%ProgramFiles%\Git\bin\bash.exe" (
  "%ProgramFiles%\Git\bin\bash.exe" "%HERE%pantalla_testigo.sh" %*
  goto :fin
)
if exist "%ProgramFiles(x86)%\Git\bin\bash.exe" (
  "%ProgramFiles(x86)%\Git\bin\bash.exe" "%HERE%pantalla_testigo.sh" %*
  goto :fin
)

echo No encontre Git Bash. Instala Git for Windows o corre el script en WSL/Linux:
echo    bash pantalla_testigo.sh
pause

:fin
endlocal
