@echo off
rem Builds idalab test targets with MSVC (x64 + x86). Run from this directory.
set "VS=C:\Program Files\Microsoft Visual Studio\18\Insiders\VC\Auxiliary\Build"
cmd /c ""%VS%\vcvarsall.bat" x64 >nul && cl /nologo /O1 /Ob0 /GS- /Fe:target64.exe target.c kernel32.lib && cl /nologo /O2 /Ob0 /GS- /arch:AVX2 /Fe:avx64.exe avx.c" || exit /b 1
cmd /c ""%VS%\vcvarsall.bat" x86 >nul && cl /nologo /O1 /Ob0 /GS- /Fe:target32.exe target.c kernel32.lib" || exit /b 1
del *.obj *.lib *.exp 2>nul
