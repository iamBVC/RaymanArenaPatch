@echo off
setlocal EnableExtensions
title Rayman Arena Patch - Build

set "SOURCE_DIR=%~dp0"
set "BUILD_DIR=%SOURCE_DIR%\build"
set "BUILD_ASI=%BUILD_DIR%\arenapatch.asi"
set "SDK_RUNTIME=%SOURCE_DIR%\discord\lib\x86\discord_game_sdk.dll"

echo Building the Rayman Arena patch...
echo.

if not exist "%SOURCE_DIR%\patch.cpp" goto :missing_source
if not exist "%SOURCE_DIR%\direct_ip_join.cpp" goto :missing_source
if not exist "%SOURCE_DIR%\discord\lib\x86\discord_game_sdk.dll.lib" goto :missing_sdk
if not exist "%SDK_RUNTIME%" goto :missing_sdk_runtime

set "VCVARS="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%V in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VCVARS=%%V\VC\Auxiliary\Build\vcvarsall.bat"
)

if defined VCVARS if not exist "%VCVARS%" set "VCVARS="
if not defined VCVARS set "VCVARS=F:\Programmi\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat"
if not exist "%VCVARS%" goto :missing_toolchain

if not exist "%BUILD_DIR%\" mkdir "%BUILD_DIR%"
if not exist "%BUILD_DIR%\" goto :failed

pushd "%BUILD_DIR%"
if errorlevel 1 goto :failed

call "%VCVARS%" x86
if errorlevel 1 goto :build_failed

cl.exe /nologo /std:c++17 /EHsc /O2 /DNDEBUG /LD ..\discord\cpp\*.cpp ..\direct_ip_join.cpp ..\patch.cpp /I..\discord\cpp /link /OUT:arenapatch.asi ..\discord\lib\x86\discord_game_sdk.dll.lib user32.lib gdi32.lib IPHLPAPI.lib Ws2_32.lib
if errorlevel 1 goto :build_failed
if not exist "arenapatch.asi" goto :build_failed

popd

echo.
echo Build completed successfully.
echo.
pause
exit /B 0

:build_failed
popd
echo The x86 build failed. The installed patch was not updated.
goto :failed

:missing_source
echo Patch source files were not found under dev\RaymanArenaPatch.
goto :failed

:missing_sdk
echo The x86 Discord Game SDK import library is missing from the source checkout.
goto :failed

:missing_sdk_runtime
echo The Discord Game SDK runtime paired with the source headers is missing.
goto :failed

:missing_toolchain
echo Visual Studio's x86 C++ build tools were not found.
echo Install the Visual C++ build tools or update the fallback path in this batch file.
goto :failed

:failed
echo.
echo Build/update stopped. Check the message above; the game patch was not intentionally replaced after a failed build.
echo.
pause
exit /B 1
