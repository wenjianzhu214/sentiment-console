@echo off
chcp 65001 >nul
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo 未检测到 Python，请先安装 Python 3.10，并在安装时勾选 Add Python to PATH。
    pause
    exit /b 1
)

python -c "import streamlit, torch, transformers, datasets" >nul 2>nul
if errorlevel 1 (
    echo 首次运行，正在安装依赖，请耐心等待...
    python -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
    if errorlevel 1 (
        echo 依赖安装失败，请检查网络后重新运行本文件。
        pause
        exit /b 1
    )
)

echo 正在启动，稍后会自动打开浏览器...
python app.py
pause
