@echo off
setlocal
set "ROOT=%~dp0"

echo Building Nebula 2.0 (Release -> dist\Nebula)...
dotnet build "%ROOT%src\Nebula.App\Nebula.App.csproj" -c Release -o "%ROOT%dist\Nebula"
if errorlevel 1 exit /b 1

echo Running Nebula.Tests...
dotnet run --project "%ROOT%tests\Nebula.Tests\Nebula.Tests.csproj" -c Release
if errorlevel 1 exit /b 1

echo.
echo Build succeeded: %ROOT%dist\Nebula\Nebula.exe
exit /b 0
