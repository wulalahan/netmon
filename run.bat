@echo off

echo ========================================
echo   NetMon - Network Monitor
echo ========================================
echo.
echo 提示: 此程序需要管理员权限才能捕获网络数据包
echo.

net session >nul 2>&1
if %errorLevel% == 0 (
    echo [OK] 已以管理员身份运行
    echo.
    echo 正在启动 NetMon...
    target\release\netmon.exe
) else (
    echo [ERROR] 需要管理员权限！
    echo.
    echo 请右键点击此脚本，选择"以管理员身份运行"
    echo 或者在PowerShell中运行: Start-Process .\run.bat -Verb RunAs
    pause
)
