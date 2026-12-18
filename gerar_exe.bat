@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo Gerando RetroFlash360.exe ...
python -m pip install --upgrade pip
python -m pip install -r requirements.txt pyinstaller
python -m PyInstaller --noconfirm --clean RetroFlash360.spec
if exist dist\RetroFlash360.exe (
  echo.
  echo Pronto: dist\RetroFlash360.exe
) else (
  echo Algo deu errado, veja as mensagens acima.
)
pause
