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

namespace rrs {
inline std::wstring policy_value(const wchar_t* key,const wchar_t* value) {
    DWORD data=0, size=sizeof(data);
    if(RegGetValueW(HKEY_LOCAL_MACHINE,key,value,RRF_RT_REG_DWORD,nullptr,&data,&size)!=ERROR_SUCCESS)
        return L"indisponível";
    return data==1 ? L"ativado" : data==0 ? L"desativado" : L"desconhecido";
}
inline std::wstring security_summary() {
    std::wstring result=L"[ SEGURANÇA LOCAL ]\r\nSecure Boot: ";
    result+=policy_value(L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",L"UEFISecureBootEnabled");
    result+=L"\r\nUAC (política configurada): ";
    result+=policy_value(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",L"EnableLUA");
    result+=L"\r\nPolítica DEP: ";
    switch(GetSystemDEPPolicy()) {
        case AlwaysOn: result+=L"sempre ativa"; break;
        case AlwaysOff: result+=L"desativada"; break;
        case OptIn: result+=L"OptIn"; break;
        case OptOut: result+=L"OptOut"; break;
        default: result+=L"desconhecida";
    }
    return result;
}
}
