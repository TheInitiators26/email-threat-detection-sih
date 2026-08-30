@echo off
setlocal enabledelayedexpansion

echo ===============================================================================
echo   Building AI Email Threat Platform Launcher (.exe)
echo ===============================================================================
echo.

set CSC=
if exist "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe" (
    set "CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
) else if exist "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe" (
    set "CSC=C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
)

if "%CSC%"=="" (
    echo [ERROR] C# Compiler ^(csc.exe^) was not found in Microsoft.NET Framework directories.
    echo Please ensure .NET Framework 4.x is installed.
    pause
    exit /b 1
)

echo [*] Using C# Compiler: %CSC%
echo [*] Compiling launcher.cs -> start_app.exe ...

"%CSC%" /nologo /target:exe /out:start_app.exe /optimize+ /platform:anycpu "%~dp0launcher.cs"

if %ERRORLEVEL% equ 0 (
    echo.
    echo [SUCCESS] start_app.exe generated successfully in:
    echo           %~dp0start_app.exe
    echo.
    echo You can now double-click 'start_app.exe' to launch both backend and frontend!
) else (
    echo.
    echo [ERROR] Failed to compile launcher.cs. Check output above.
)

endlocal
