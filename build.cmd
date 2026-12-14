@echo off
setlocal
set "ROOT=%~dp0"

echo Building Nebula 2.3 (Release -> dist\Nebula)...
dotnet restore "%ROOT%Nebula.sln" -p:RestoreSources= -p:NuGetAudit=false
if errorlevel 1 exit /b 1
dotnet build "%ROOT%src\Nebula.App\Nebula.App.csproj" -c Release --no-restore -o "%ROOT%dist\Nebula"
if errorlevel 1 exit /b 1

echo Running Nebula.Tests...
dotnet build "%ROOT%tests\Nebula.Tests\Nebula.Tests.csproj" -c Release --no-restore
if errorlevel 1 exit /b 1
dotnet run --project "%ROOT%tests\Nebula.Tests\Nebula.Tests.csproj" -c Release --no-build
if errorlevel 1 exit /b 1

echo.
echo Build succeeded: %ROOT%dist\Nebula\Nebula.exe
exit /b 0
