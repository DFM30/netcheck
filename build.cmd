@echo off
setlocal
cd /d "%~dp0"
if not exist build mkdir build
cl /nologo /std:c++17 /EHsc /W4 /D_CRT_SECURE_NO_WARNINGS /utf-8 /O2 src\main.cpp src\network_windows.cpp /Fobuild\ /Febuild\netcheck.exe /link iphlpapi.lib ws2_32.lib || exit /b 1
cl /nologo /std:c++17 /EHsc /W4 /D_CRT_SECURE_NO_WARNINGS /utf-8 tests\diagnostic.cpp /Fobuild\ /Febuild\diagnostic-test.exe || exit /b 1
build\diagnostic-test.exe || exit /b 1
python tests\demo.py build\netcheck.exe || exit /b 1
