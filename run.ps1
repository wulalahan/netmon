# NetMon 启动脚本 (PowerShell)
# 需要以管理员身份运行

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  NetMon - Network Monitor" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# 检查是否以管理员身份运行
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($isAdmin) {
    Write-Host "[OK] 已以管理员身份运行" -ForegroundColor Green
    Write-Host ""
    Write-Host "正在启动 NetMon..." -ForegroundColor Yellow
    & ".\target\release\netmon.exe"
} else {
    Write-Host "[ERROR] 需要管理员权限！" -ForegroundColor Red
    Write-Host ""
    Write-Host "请右键点击此脚本，选择'以管理员身份运行'" -ForegroundColor Yellow
    Write-Host "或者运行: Start-Process .\run.ps1 -Verb RunAs" -ForegroundColor Yellow
    Write-Host ""
    pause
}
