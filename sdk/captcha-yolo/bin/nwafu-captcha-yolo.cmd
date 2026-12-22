@echo off
rem NWAFU image-captcha recognizer (captchaSwitch=1, 80x30 JPEG).
rem Prefers the native ONNX Runtime helper (no Python needed); falls back to
rem the Python ONNX Runtime script only when the native exe is absent.
rem Usage:  nwafu-captcha-yolo.cmd captcha.jpg [--text] [--provider auto|cpu|dml|cuda]
rem Env:    NWAFU_CAPTCHA_YOLO_PROVIDER (auto|cpu|dml|cuda), NWAFU_CAPTCHA_YOLO_MODEL,
rem         PYTHON (default: python on PATH; only used for the Python fallback)
rem Output: one-line JSON: {"text":"abcd","confidence":...,"chars":[...], "provider_used":...}
setlocal
if exist "%~dp0nwafu-captcha-yolo.exe" (
  "%~dp0nwafu-captcha-yolo.exe" %*
  exit /b %ERRORLEVEL%
)
set "PY=%PYTHON%"
if "%PY%"=="" set "PY=python"
"%PY%" "%~dp0..\scripts\predict.py" %*
exit /b %ERRORLEVEL%
