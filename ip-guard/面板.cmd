@echo off
chcp 65001 >nul
wscript.exe "%~dp0panel.vbs" %*
