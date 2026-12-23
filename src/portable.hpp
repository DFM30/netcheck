#pragma once
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <filesystem>
#include <string>
namespace rrs {
inline bool portable_directory() {
    std::wstring path(32768,L'\0');
    DWORD n=GetModuleFileNameW(nullptr,path.data(),static_cast<DWORD>(path.size()));
    if(!n || n>=path.size()) return false;
    path.resize(n);
    std::error_code ec;
    std::filesystem::current_path(std::filesystem::path(path).parent_path(),ec);
    return !ec;
}
}
#endif
