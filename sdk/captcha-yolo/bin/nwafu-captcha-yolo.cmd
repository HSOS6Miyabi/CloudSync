@echo off
rem Standalone NWAFU image-captcha recognizer (captchaSwitch=1, 80x30 JPEG).
rem Usage:  nwafu-captcha-yolo.cmd captcha.jpg [--text]
rem Env:    PYTHON  (default: python on PATH)
rem Output: one-line JSON: {"text":"abcd","confidence":...,"chars":[...]}
setlocal
set "PY=%PYTHON%"
if "%PY%"=="" set "PY=python"
"%PY%" "%~dp0..\scripts\predict.py" %*
exit /b %ERRORLEVEL%
