@echo off
setlocal EnableExtensions
cd /d "%~dp0"

echo ============================================
echo   LOCK.IN - build IP_Inspector.exe
echo ============================================
echo.

rem --- Preflight checks ---
if not exist "main.py" goto :no_sources
if not exist "IP_Inspector.spec" goto :no_sources
if not exist "app.ico" goto :no_icon
if not exist "web\index.html" goto :no_web

where python >nul 2>nul
if errorlevel 1 goto :no_python

python -m PyInstaller --version >nul 2>nul
if errorlevel 1 goto :no_pyinstaller

rem --- Clean build ---
echo [1/3] Cleaning build\ and dist\IP_Inspector...
if exist "build" rmdir /s /q "build"
if exist "dist\IP_Inspector" rmdir /s /q "dist\IP_Inspector"

echo [2/3] Running PyInstaller...
python -m PyInstaller --noconfirm --clean IP_Inspector.spec
if errorlevel 1 goto :build_failed

if not exist "dist\IP_Inspector\IP_Inspector.exe" goto :no_exe

echo [3/3] Checking bundled files...
rem PyInstaller 6.x (onedir) кладёт datas в _internal; старые версии — рядом с exe.
if exist "dist\IP_Inspector\_internal\app.ico" goto :icon_ok
if exist "dist\IP_Inspector\app.ico" goto :icon_ok
goto :no_bundled_icon

:icon_ok
if not exist "dist\IP_Inspector\_internal\web\index.html" goto :no_bundled_web

echo.
echo [OK] Build finished.
echo      EXE: %CD%\dist\IP_Inspector\IP_Inspector.exe
echo      app.ico is bundled with the app.
echo      Ship the whole dist\IP_Inspector folder (exe + _internal).
exit /b 0

:no_sources
echo [ERROR] main.py or IP_Inspector.spec not found. Run build.bat from the project folder.
goto :fail

:no_icon
echo [ERROR] app.ico not found in the project folder.
goto :fail

:no_web
echo [ERROR] web\index.html not found.
goto :fail

:no_python
echo [ERROR] Python not found in PATH. Install Python 3.10+.
goto :fail

:no_pyinstaller
echo [ERROR] PyInstaller is not installed. Run:
echo         python -m pip install pyinstaller
goto :fail

:build_failed
echo.
echo [ERROR] PyInstaller failed. See the output above.
goto :fail

:no_exe
echo [ERROR] Build reported success, but dist\IP_Inspector\IP_Inspector.exe is missing.
goto :fail

:no_bundled_icon
echo [ERROR] app.ico is missing in dist\IP_Inspector. Check datas= in IP_Inspector.spec.
goto :fail

:no_bundled_web
echo [ERROR] web\index.html is missing in dist\IP_Inspector\_internal. Check datas= in IP_Inspector.spec.
goto :fail

:fail
echo.
echo Build failed.
exit /b 1
