@echo off
cd /d "%~dp0.."
py -3 -m pip install pyinstaller==6.14.2 || exit /b 1
py -3 -m PyInstaller --clean --noconfirm --onefile --icon assets/clutch.ico --windowed --name "CLUTCH-WebAudit" src/desktop.py || exit /b 1
echo Built dist\CLUTCH-WebAudit.exe
pause
