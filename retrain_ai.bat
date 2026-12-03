@echo off
chcp 65001 >nul
cd /d "%~dp0backend"
echo ============================================================
echo   PhishGuard AI - ИИ ni qayta o'qitish (retrain)
echo ============================================================
"C:\Users\user_15184\AppData\Local\Programs\Python\Python312\python.exe" update_and_retrain.py %*
pause
