@echo off
title VIPER SENTINEL | STOPPING...
echo Viper Sentinel durduruluyor...
taskkill /f /im pythonw.exe /t >nul 2>&1
taskkill /f /im python.exe /t >nul 2>&1
echo.
echo [TAMAM] Viper Sentinel motoru kapatildi.
timeout /t 2 >nul
exit
