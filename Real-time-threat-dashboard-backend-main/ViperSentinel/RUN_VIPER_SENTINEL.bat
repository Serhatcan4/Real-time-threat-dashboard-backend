@echo off
:: Klasör yolunu sabitle
cd /d "%~dp0"
title VIPER SENTINEL DASHBOARD
color 0a

echo ===================================================
echo    VIPER SENTINEL - DEFENSIVE ENGINE STARTING
echo ===================================================
echo.

:: Python kontrolü
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] HATA: Python bulunamadi! 
    echo Lutfen Python'un yuklu oldugundan ve 'Add to PATH' seceneginin isaretli oldugundan emin olun.
    pause
    exit
)

:: Kütüphane kontrolü ve yükleme
echo [*] Moduller kontrol ediliyor...
pip install flask flask-cors psutil pefile >nul 2>&1

echo [*] Tarayici aciliyor...
start "" "http://127.0.0.1:5000"

echo [*] Motor baslatiliyor...
echo [NOT] Bu pencereyi kapatmayin, kapattiginizda sistem durur.
echo.

:: Motoru çalıştır
python sentinel_engine.py

:: Eğer bir hata olursa pencere kapanmasın ki görebilelim
if %errorlevel% neq 0 (
    echo.
    echo [!] SISTEM DURDU VEYA HATA ALINDI!
    echo Hatayi yukarida gorebilirsiniz.
    pause
)
pause
