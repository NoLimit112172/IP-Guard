@echo off
setlocal
chcp 65001 >nul
set "winps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
"%winps%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0tests\guard.test.ps1" || goto fail
"%winps%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0tests\firewall-sync.test.ps1" || goto fail
"%winps%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0tests\firewall-task.test.ps1" || goto fail
"%winps%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0tests\dashboard.test.ps1" || goto fail
"%ProgramFiles%\nodejs\node.exe" --test "%~dp0tests\stun.test.mjs" || goto fail
echo.
echo IP-Guard offline tests passed.
pause
exit /b 0
:fail
echo Check failed. See the message above.
pause
exit /b 1
