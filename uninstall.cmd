@echo off
rem Cleanly removes Nebula system integration (Nebula process, autostart task, Firewall rule, WinDivert service, Defender exclusion).
setlocal
set "ROOT=%~dp0"

net session >nul 2>&1
if errorlevel 1 (
    echo Administrator rights are required. Right-click uninstall.cmd and choose "Run as administrator".
    pause
    exit /b 1
)

echo Stopping Nebula.exe...
taskkill /f /im Nebula.exe >nul 2>&1

echo Removing Nebula autostart task...
schtasks /delete /tn "NebulaDPI" /f >nul 2>&1

echo Removing Windows Firewall rule for Telegram LAN proxy...
netsh advfirewall firewall delete rule name="Nebula Telegram WS Proxy (LAN)" >nul 2>&1

echo Removing WinDivert driver services...
sc stop WinDivert >nul 2>&1
sc delete WinDivert >nul 2>&1
sc stop WinDivert14 >nul 2>&1
sc delete WinDivert14 >nul 2>&1
sc stop Monkey >nul 2>&1
sc delete Monkey >nul 2>&1

echo Removing Windows Defender exclusion for this folder...
set "NEBULA_EXCL_PATH=%ROOT:~0,-1%"
powershell -NoProfile -Command "Remove-MpPreference -ExclusionPath $env:NEBULA_EXCL_PATH -ErrorAction SilentlyContinue" >nul 2>&1

echo.
echo Done. You can now delete this folder safely.
pause
exit /b 0
