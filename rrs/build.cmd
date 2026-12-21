@echo off
setlocal
cd /d "%~dp0"
if not exist build mkdir build
set "flags=/nologo /std:c++20 /EHsc /utf-8 /W4 /O2 /MT /DUNICODE /D_UNICODE"
cl %flags% tests\report.cpp /Fobuild\report.obj /Febuild\report.exe || exit /b 1
build\report.exe || exit /b 1
cl %flags% src\main.cpp /Fobuild\main.obj /Febuild\NetCheck.exe /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib iphlpapi.lib ws2_32.lib wevtapi.lib || exit /b 1
start "" /wait build\NetCheck.exe --self-test
exit /b %errorlevel%
