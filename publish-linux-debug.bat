@echo off
setlocal
rem Publishes the self-contained, single-file Linux x64 Debug build (dnas) to Build\Publish\linux-x64-debug.
rem SolutionDir is passed so the build step uses the repo's Build\ folder, like Visual Studio does.
set "OUT=%~dp0Build\Publish\linux-x64-debug"

rem Start from an empty folder, so files from older publishes can't end up in a deployment.
if exist "%OUT%" rmdir /s /q "%OUT%"
dotnet publish "%~dp0DNASServer.csproj" -c Debug -o "%OUT%" "-p:SolutionDir=%~dp0."
if errorlevel 1 exit /b %errorlevel%

rem The server reads its certificate and key from keys\ next to the executable.
mkdir "%OUT%\keys"
copy /y "%~dp0KeyCert\dnas1.*" "%OUT%\keys"
