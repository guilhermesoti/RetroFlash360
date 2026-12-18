@echo off
chcp 65001 >nul
echo Instalando dependencias do RetroFlash 360...
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
echo.
echo Pronto. Use iniciar.bat para abrir o programa.
pause
