@echo off
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
echo ========================================================================
echo   PhishGuard AI — 1,200,000+ Real URLs Dataset & Hybrid Model Retrain
echo ========================================================================
echo.
cd /d "%~dp0backend"
python -X utf8 build_1m_dataset.py --target-size 1200000
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Dataset build failed!
    pause
    exit /b 1
)
echo.
python -X utf8 train_1m_model.py
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Model training failed!
    pause
    exit /b 1
)
echo.
echo [OK] 1.2M+ Hybrid AI model updated in models\url_model.pkl!
pause
