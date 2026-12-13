@echo off
setlocal
set "PYW="
for /f "delims=" %%i in ('where pythonw 2^>nul') do if not defined PYW set "PYW=%%i"
for %%v in (313 312 311 310) do if exist "%LocalAppData%\Programs\Python\Python%%v\pythonw.exe" if not defined PYW set "PYW=%LocalAppData%\Programs\Python\Python%%v\pythonw.exe"
if not defined PYW (
  echo Python bulunamadi, kuruluyor. Lutfen bekle...
  powershell -NoProfile -Command "Invoke-WebRequest https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe -OutFile $env:TEMP\py_kur.exe"
  "%TEMP%\py_kur.exe" /passive InstallAllUsers=0 PrependPath=1 Include_tcltk=1 Include_launcher=0
  set "PYW=%LocalAppData%\Programs\Python\Python312\pythonw.exe"
)
if not exist "%PYW%" (
  echo Python kurulamadi. Internet baglantini kontrol edip tekrar dene.
  pause
  exit /b 1
)
start "" "%PYW%" "%~dp0vt_koruma.pyw"
