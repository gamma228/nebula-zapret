@echo off
rem Cleanly removes Nebula system integration (autostart task, WinDivert service, Defender exclusion).
setlocal
set "ROOT=%~dp0"

net session >nul 2>&1
if errorlevel 1 (
    echo Administrator rights are required. Right-click uninstall.cmd and choose "Run as administrator".
    pause
    exit /b 1
)

echo Stopping winws2.exe...
taskkill /f /im winws2.exe >nul 2>&1

echo Removing Nebula autostart task...
schtasks /delete /tn "NebulaDPI" /f >nul 2>&1

echo Removing WinDivert driver services...
sc stop WinDivert >nul 2>&1
sc delete WinDivert >nul 2>&1
sc stop Monkey >nul 2>&1
sc delete Monkey >nul 2>&1

echo Removing Windows Defender exclusion for this folder...
set "NEBULA_EXCL_PATH=%ROOT:~0,-1%"
powershell -NoProfile -Command "Remove-MpPreference -ExclusionPath $env:NEBULA_EXCL_PATH -ErrorAction SilentlyContinue" >nul 2>&1

echo.
echo Done. You can now delete this folder safely.
pause
exit /b 0
