#pragma once
#include <windows.h>
#include <sstream>
namespace rrs {
inline std::wstring inventory() {
    SYSTEM_INFO sys{};
    GetNativeSystemInfo(&sys);
    MEMORYSTATUSEX mem{};
    mem.dwLength=sizeof(mem);
    std::wostringstream out;
    out << L"[ HARDWARE ]  CPU "
        << (sys.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_AMD64 ? L"x64" :
            sys.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_ARM64 ? L"ARM64" : L"outra")
        << L"  |  Processadores lógicos: " << GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (GlobalMemoryStatusEx(&mem))
        out << L"\r\nRAM utilizável: " << (mem.ullTotalPhys>>20) << L" MiB  |  Livre: "
            << (mem.ullAvailPhys>>20) << L" MiB";
    else out << L"\r\nRAM indisponível";
    ULARGE_INTEGER freeBytes{}, total{};
    if (GetDiskFreeSpaceExW(nullptr,&freeBytes,&total,nullptr))
        out << L"\r\nVolume de trabalho: " << (freeBytes.QuadPart>>20) << L" MiB disponíveis de "
            << (total.QuadPart>>20) << L" MiB";
    else out << L"\r\nVolume indisponível";
    return out.str();
}
}
