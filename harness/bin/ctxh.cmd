@echo off
REM ctxh launcher for Windows. The real launcher is the bash script next to
REM this file; cmd cannot execute it directly, and the bash on PATH is often
REM WSL (which would try to start Linux). Prefer Git Bash, then a plain bash.
setlocal
set "BASH=%ProgramFiles%\Git\bin\bash.exe"
if not exist "%BASH%" set "BASH=%ProgramFiles(x86)%\Git\bin\bash.exe"
if not exist "%BASH%" set "BASH=%LOCALAPPDATA%\Programs\Git\bin\bash.exe"
if not exist "%BASH%" set "BASH=bash"
"%BASH%" "%~dp0ctxh" %*
