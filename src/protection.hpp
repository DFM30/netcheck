#pragma once
#include <windows.h>
#include <wbemidl.h>
#include <netfw.h>
#include <string>

namespace rrs {
template<class T> struct ComObject {
    T* ptr=nullptr;
    ComObject()=default;
    ComObject(const ComObject&)=delete;
    ComObject& operator=(const ComObject&)=delete;
    ~ComObject(){ if(ptr) ptr->Release(); }
};
struct ComScope {
    HRESULT result=CoInitializeEx(nullptr,COINIT_MULTITHREADED);
    ~ComScope(){ if(SUCCEEDED(result)) CoUninitialize(); }
};
struct BString {
    BSTR value;
    explicit BString(const wchar_t* s):value(SysAllocString(s)){}
    BString(const BString&)=delete;
    BString& operator=(const BString&)=delete;
    ~BString(){ SysFreeString(value); }
};
inline std::wstring fw_status() {
    ComScope com;
    ComObject<INetFwPolicy2> fw;
    if(FAILED(com.result) || FAILED(CoCreateInstance(CLSID_NetFwPolicy2,nullptr,CLSCTX_INPROC_SERVER,
        IID_INetFwPolicy2,reinterpret_cast<void**>(&fw.ptr)))) return L"Firewall indisponível";
    long active=0;
    bool known=SUCCEEDED(fw.ptr->get_CurrentProfileTypes(&active));
    std::wstring out=L"[ FIREWALL ]";
    for(auto profile:{NET_FW_PROFILE2_DOMAIN,NET_FW_PROFILE2_PRIVATE,NET_FW_PROFILE2_PUBLIC}) {
        out+=profile==NET_FW_PROFILE2_DOMAIN?L"\r\nDomínio":profile==NET_FW_PROFILE2_PRIVATE?L"\r\nPrivado":L"\r\nPúblico";
        if(known && (active & profile)) out+=L" (em uso)";
        VARIANT_BOOL enabled=VARIANT_FALSE;
        out+=FAILED(fw.ptr->get_FirewallEnabled(profile,&enabled))?L": indisponível":
             enabled==VARIANT_TRUE?L": ativado":L": desativado";
    }
    return out;
}
inline std::wstring av_status() {
    ComScope com;
    ComObject<IWbemLocator> locator;
    ComObject<IWbemServices> service;
    ComObject<IEnumWbemClassObject> items;
    ComObject<IWbemClassObject> item;
    BString ns(L"ROOT\\Microsoft\\Windows\\Defender"), lang(L"WQL"),
            query(L"SELECT AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge FROM MSFT_MpComputerStatus");
    ULONG count=0;
    if(FAILED(com.result) || !ns.value || !query.value || !lang.value ||
       FAILED(CoCreateInstance(CLSID_WbemLocator,nullptr,CLSCTX_INPROC_SERVER,IID_IWbemLocator,
                               reinterpret_cast<void**>(&locator.ptr))) ||
       FAILED(locator.ptr->ConnectServer(ns.value,nullptr,nullptr,nullptr,WBEM_FLAG_CONNECT_USE_MAX_WAIT,nullptr,nullptr,&service.ptr)) ||
       FAILED(CoSetProxyBlanket(service.ptr,RPC_C_AUTHN_WINNT,RPC_C_AUTHZ_NONE,nullptr,
              RPC_C_AUTHN_LEVEL_CALL,RPC_C_IMP_LEVEL_IMPERSONATE,nullptr,EOAC_NONE)) ||
       FAILED(service.ptr->ExecQuery(lang.value,query.value,WBEM_FLAG_FORWARD_ONLY|WBEM_FLAG_RETURN_IMMEDIATELY,nullptr,&items.ptr)) ||
       FAILED(items.ptr->Next(4000,1,&item.ptr,&count)) || count!=1)
        return L"Defender indisponível. Verifique o provedor WMI e as permissões.";
    std::wstring out=L"[ MICROSOFT DEFENDER ]";
    auto field=[&](const wchar_t* key,const wchar_t* label,bool age=false) {
        out+=label;
        VARIANT v{};
        HRESULT result=item.ptr->Get(key,0,&v,nullptr,nullptr);
        if(SUCCEEDED(result) && !age && v.vt==VT_BOOL)
            out+=v.boolVal==VARIANT_TRUE?L"ativado":L"desativado";
        else if(SUCCEEDED(result) && age && v.vt==VT_I4 && v.lVal>=0 && v.lVal<65535)
            out+=std::to_wstring(v.lVal)+L" dia(s)";
        else out+=L"indisponível";
        VariantClear(&v);
    };
    field(L"AntivirusEnabled",L"\r\nAntivírus: ");
    field(L"RealTimeProtectionEnabled",L"\r\nMonitoramento em tempo real: ");
    field(L"AntivirusSignatureAge",L"\r\nIdade das assinaturas: ",true);
    return out;
}
}
