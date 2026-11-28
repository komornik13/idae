@echo off
rem Builds the IDA emulator reverse-engineering challenges (x64, MSVC).
rem Sources in src\, binaries and PDBs written to bin\. Works from any cwd.
setlocal
cd /d "%~dp0" || exit /b 1
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Insiders\VC\Auxiliary\Build\vcvarsall.bat"
if not exist bin mkdir bin

call :build check_key     || exit /b 1
call :build vm_mini       || exit /b 1
call :build decode_hash   || exit /b 1
call :build xorstr        || exit /b 1
call :build ntcalls       || exit /b 1
call :build memwrite      || exit /b 1

rem cpp_login is a C++ iostream challenge built with MinGW g++ (dynamic libstdc++, so cin/cout are
rem DLL data imports -- the real-world crackme pattern). Skipped if no g++ is on PATH.
where g++ >nul 2>nul && (
    g++ -O1 -o bin\cpp_login.exe src\cpp_login.cpp && echo   built cpp_login.exe ^(g++^)
) || echo   skipping cpp_login.exe ^(g++ not found on PATH^)

del bin\*.obj bin\*.exp bin\*.lib bin\*.ilk bin\vc140.pdb 2>nul
echo Build OK
exit /b 0

:build
cmd /c "call "%VCVARS%" x64 >nul && cl /nologo /O2 /Zi /GS- /MT /Fobin\ /Fdbin\ /Fe:bin\%1.exe src\%1.c" || exit /b 1
exit /b 0
