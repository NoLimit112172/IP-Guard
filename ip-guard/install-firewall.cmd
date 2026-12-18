@echo off
setlocal
chcp 65001 >nul
echo IP-Guard  将安装守护并自动维护 Claude Desktop 的 IPv4 和 IPv6 防直连规则。
echo.
echo 此选项会阻止 Claude 主程序连接本机以外的地址，允许它连接回环代理。
echo 只开 TUN、使用局域网代理或没有本机代理时，Claude 可能无法联网。
echo 如果不确定，请按 N 退出，改用 install.cmd 安装普通监测。
echo.
"%SystemRoot%\System32\choice.exe" /C YN /N /M "确认已配置本机回环代理，并启用自动补规则？ [Y/N] "
if not "%errorlevel%"=="1" exit /b 1
call "%~dp0install.cmd" -EnableClaudeFirewall
exit /b %errorlevel%
