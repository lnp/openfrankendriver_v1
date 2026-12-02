@echo off
setlocal
cd /d "%~dp0"

echo [1/2] Setting up MSVC x64 environment...
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "VCVARS="
if exist "%VSWHERE%" (
    for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -property installationPath`) do (
        if exist "%%~I\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%~I\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if not defined VCVARS if exist "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if exist "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if exist "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if exist "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat"

if defined VCVARS (
    call "%VCVARS%" >nul
)
where cl >nul 2>&1
if errorlevel 1 (
    echo ERROR: MSVC x64 cl.exe not found!
    exit /b 1
)

echo [2/2] Compiling install_helper.c...
cl /nologo /utf-8 /O2 /MT /Fe:install_helper.exe install_helper.c shell32.lib ole32.lib advapi32.lib /link /SUBSYSTEM:WINDOWS
set "RC=%ERRORLEVEL%"
if exist install_helper.obj del install_helper.obj
if not "%RC%"=="0" (
    echo ERROR: Compilation failed with code %RC%!
    exit /b %RC%
)
echo Compilation finished: %~dp0install_helper.exe
endlocal
exit /b 0
