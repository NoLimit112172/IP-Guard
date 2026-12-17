@echo off
chcp 65001 >nul
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0maintenance.ps1" -Unblock
set "rc=%ERRORLEVEL%"
if not "%rc%"=="0" echo 解除未完成，请查看守护日志。
pause
exit /b %rc%
