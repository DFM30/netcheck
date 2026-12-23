@echo off
setlocal
cd /d "%~dp0"
if not exist build mkdir build
set "flags=/nologo /std:c++17 /EHsc /W4 /D_CRT_SECURE_NO_WARNINGS /utf-8 /O2 /MT"
cl %flags% src\main.cpp src\network_windows.cpp /Fobuild\ /Febuild\netcheck.exe /link iphlpapi.lib ws2_32.lib || exit /b 1
cl %flags% src\gui_windows.cpp src\network_windows.cpp /Fobuild\ /Febuild\netcheck-gui.exe /link /SUBSYSTEM:WINDOWS iphlpapi.lib ws2_32.lib user32.lib gdi32.lib advapi32.lib ole32.lib oleaut32.lib wbemuuid.lib uuid.lib || exit /b 1
cl %flags% tests\diagnostic.cpp /Fobuild\ /Febuild\diagnostic-test.exe || exit /b 1
build\diagnostic-test.exe || exit /b 1
python tests\demo.py build\netcheck.exe || exit /b 1
python tests\gui_smoke.py build\netcheck-gui.exe || exit /b 1
