@echo off

:: Ask for Administrator permission if we do not already have it.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

:: Move into the folder where this batch file is located.
cd /d "%~dp0"

echo Starting AI Network Security Monitor...

:: Let Suricata find Npcap.
set "PATH=C:\Windows\System32\Npcap;%PATH%"

:: Start Suricata.
start "Suricata" "C:\Program Files\Suricata\suricata.exe" -c "C:\Program Files\Suricata\suricata.yaml" -i "\Device\NPF_{3E48D5C3-0A61-44FE-BEAF-049F8C99225E}"

:: Give Suricata a few seconds to start.
timeout /t 3 /nobreak >nul

:: Start the dashboard.
py -m streamlit run dashboard.py

pause