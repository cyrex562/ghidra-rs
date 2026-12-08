@echo off
rem Rebuilds the MSVC fixtures (features-msvc-*.exe, funcs-msvc-*.exe) from ..\elf\features.c and ..\elf\funcs.c.
rem Needs Visual Studio's C++ tools; set VCVARS if vcvars64.bat is elsewhere.
rem Both sources use GNU __attribute__((noinline[, noreturn])); the shared .c is not edited, msvc_compat.h (force-included) maps every __attribute__(x) to
rem __declspec(noinline) (noreturn on funcs.c die is lost, see docs/decompiler-shapes.md G8).
rem classes.cpp is C++: /EHsc (C++ exceptions), RTTI stays on (the default /GR).
rem Flags: /Od or /O2, /MD (dynamic CRT), no /Zi (no debug info, so no PDB path in the image), /link /DEBUG:NONE.

setlocal
if "%VCVARS%"=="" set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvars64.bat"
call "%VCVARS%" >nul || exit /b 1
cd /d "%~dp0"
cl.exe 2>&1 | findstr /i "Version"
set "ATTR=/I. /FImsvc_compat.h"
call :build features
call :build funcs
call :buildcpp classes
del /q *-msvc-*.obj 2>nul
del /q *-msvc-*.pdb *-msvc-*.lib *-msvc-*.exp 2>nul
endlocal
exit /b 0

:build
cl.exe /nologo %ATTR% /Od /MD /Fo:%1-msvc-O0.obj /Fe:%1-msvc-O0.exe ..\elf\%1.c /link /DEBUG:NONE || exit /b 1
cl.exe /nologo %ATTR% /O2 /MD /Fo:%1-msvc-O2.obj /Fe:%1-msvc-O2.exe ..\elf\%1.c /link /DEBUG:NONE || exit /b 1
exit /b 0

:buildcpp
cl.exe /nologo %ATTR% /EHsc /GR /Od /MD /Fo:%1-msvc-O0.obj /Fe:%1-msvc-O0.exe ..\elf\%1.cpp /link /DEBUG:NONE || exit /b 1
cl.exe /nologo %ATTR% /EHsc /GR /O2 /MD /Fo:%1-msvc-O2.obj /Fe:%1-msvc-O2.exe ..\elf\%1.cpp /link /DEBUG:NONE || exit /b 1
exit /b 0
