@echo off
setlocal
set ROOT=%~dp0
rem cl.exe/link.exe drop .obj/.lib/.exp next to the CALLER's current
rem directory unless we are standing in ROOT ourselves - matters once this
rem is invoked from somewhere else (loader/test/run.php, a CI job, ...).
cd /d "%ROOT%"
set DEVEL=D:\zervixo-protect\toolchain\devel\php-8.4.28-devel-vs17-x64
set VCVARS="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"

if not exist %VCVARS% (
  echo vcvars64.bat not found at %VCVARS%
  exit /b 1
)
if not exist "%ROOT%zx_key.h" (
  echo zx_key.h missing: run "php generate_key.php %ROOT%" first.
  exit /b 1
)

call %VCVARS% >nul
if errorlevel 1 exit /b 1

cl.exe /nologo /LD /O2 /W3 /MD /DPHP_WIN32 /DZEND_WIN32 ^
  /I"%DEVEL%\include" /I"%DEVEL%\include\main" /I"%DEVEL%\include\Zend" /I"%DEVEL%\include\TSRM" /I"%DEVEL%\include\win32" ^
  "%ROOT%zx_loader.c" ^
  /link /LIBPATH:"%DEVEL%\lib" php8.lib advapi32.lib /OUT:"%ROOT%zx_loader.dll"
