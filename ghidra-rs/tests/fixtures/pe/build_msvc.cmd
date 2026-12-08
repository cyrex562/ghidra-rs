@echo off
rem Rebuilds the MSVC fixtures (features-msvc-*.exe, funcs-msvc-*.exe) from ..\elf\features.c and ..\elf\funcs.c.
rem Needs Visual Studio's C++ tools; set VCVARS if vcvars64.bat is elsewhere.
rem Both sources use GNU __attribute__((noinline[, noreturn])); the shared .c is not edited, msvc_compat.h (force-included) maps every __attribute__(x) to
rem __declspec(noinline) (noreturn on funcs.c die is lost, see docs/decompiler-shapes.md G8).
rem classes.cpp is C++: /EHsc (C++ exceptions), RTTI stays on (the default /GR).
rem The 32-bit images (features-msvc32-O0/O2.exe, funcs-msvc32-*, classes-msvc32-*, same flags, vcvars32.bat) are built too; X86=1 builds only them, X86=0 only the 64-bit ones.
rem Flags: /Od or /O2, /MD (dynamic CRT), no /Zi (no debug info, so no PDB path in the image), /link /DEBUG:NONE.

setlocal
rem No X86 set: build the 32-bit images first in a child cmd (a clean environment, vcvars32), then the 64-bit ones here. X86=0 builds only the 64-bit images.
if "%X86%"=="" (
  cmd /c "set X86=1&& "%~f0"" || exit /b 1
  set "X86=0"
)
set "TAG=msvc"
if "%X86%"=="1" set "TAG=msvc32"
set "BUILD=C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build"
if "%VCVARS%"=="" if "%X86%"=="1" set "VCVARS=%BUILD%\vcvars32.bat"
if "%VCVARS%"=="" set "VCVARS=%BUILD%\vcvars64.bat"
call "%VCVARS%" >nul || exit /b 1
cd /d "%~dp0"
cl.exe 2>&1 | findstr /i "Version"
set "ATTR=/I. /FImsvc_compat.h"
call :build features
call :build funcs
call :buildcpp classes
del /q *-%TAG%-*.obj 2>nul
del /q *-%TAG%-*.pdb *-%TAG%-*.lib *-%TAG%-*.exp 2>nul
endlocal
exit /b 0

:build
cl.exe /nologo %ATTR% /Od /MD /Fo:%1-%TAG%-O0.obj /Fe:%1-%TAG%-O0.exe ..\elf\%1.c /link /DEBUG:NONE || exit /b 1
cl.exe /nologo %ATTR% /O2 /MD /Fo:%1-%TAG%-O2.obj /Fe:%1-%TAG%-O2.exe ..\elf\%1.c /link /DEBUG:NONE || exit /b 1
exit /b 0

:buildcpp
cl.exe /nologo %ATTR% /EHsc /GR /Od /MD /Fo:%1-%TAG%-O0.obj /Fe:%1-%TAG%-O0.exe ..\elf\%1.cpp /link /DEBUG:NONE || exit /b 1
cl.exe /nologo %ATTR% /EHsc /GR /O2 /MD /Fo:%1-%TAG%-O2.obj /Fe:%1-%TAG%-O2.exe ..\elf\%1.cpp /link /DEBUG:NONE || exit /b 1
exit /b 0
