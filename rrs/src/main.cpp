#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include "collect.hpp"
#include <future>
#include <chrono>
#include <cwchar>

namespace {
using namespace rrs;
HWND output, refresh, save, status;
HFONT fixedFont, uiFont;
std::future<Snapshot> pending;
wstring report;
constexpr int refreshId = 101, saveId = 102;

wstring timestamp() {
    SYSTEMTIME t{};
    GetLocalTime(&t);
    wchar_t b[48]{};
    swprintf_s(b, 48, L"%04u-%02u-%02u_%02u-%02u-%02u-%03u",
        unsigned(t.wYear), unsigned(t.wMonth), unsigned(t.wDay), unsigned(t.wHour),
        unsigned(t.wMinute), unsigned(t.wSecond), unsigned(t.wMilliseconds));
    return b;
}
Snapshot collect() {
    Snapshot s;
    WSADATA ws{};
    int rc = WSAStartup(MAKEWORD(2,2), &ws);
    if (!rc) {
        adapters(s);
        tcp(s);
        WSACleanup();
    } else s.networkError = s.tcpError = error(rc);
    s.defender = defenderHistory();
    return s;
}
void exportReport(HWND window) {
    wchar_t path[32768]{};
    DWORD n = GetModuleFileNameW(nullptr, path, 32768);
    if (!n || n >= 32768) {
        MessageBoxW(window, L"Pasta do programa indisponível.", L"NetCheck", MB_ICONERROR);
        return;
    }
    wstring file(path);
    file.resize(file.find_last_of(L"\\") + 1);
    file += L"NetCheck-" + timestamp() + L".txt";
    HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        MessageBoxW(window, L"Não foi possível criar o TXT ao lado do executável. Verifique a permissão de escrita e o espaço livre.", L"NetCheck", MB_ICONERROR);
        return;
    }
    wstring content = L"\uFEFF" + report;
    DWORD bytes = static_cast<DWORD>(content.size() * sizeof(wchar_t)), written{};
    bool success = WriteFile(h, content.data(), bytes, &written, nullptr) &&
                   bytes == written && FlushFileBuffers(h);
    CloseHandle(h);
    if (!success) {
        DeleteFileW(file.c_str());
        MessageBoxW(window, L"Falha de gravação. Verifique o dispositivo.", L"NetCheck", MB_ICONERROR);
    } else MessageBoxW(window, file.c_str(), L"Relatório salvo", MB_ICONINFORMATION);
}
void begin(HWND window) {
    if (pending.valid()) return;
    EnableWindow(refresh, FALSE);
    EnableWindow(save, FALSE);
    SetWindowTextW(status, L"Coleta local em andamento...");
    SetWindowTextW(output, L"Consultando o Windows...");
    try {
        pending = std::async(std::launch::async, collect);
        if (!SetTimer(window, 1, 70, nullptr)) { pending.wait(); SendMessageW(window, WM_TIMER, 1, 0); }
    } catch (...) {
        SetWindowTextW(status, L"Falha ao iniciar. Tente novamente.");
        EnableWindow(refresh, TRUE);
    }
}
HWND control(HWND parent, const wchar_t* type, const wchar_t* label, DWORD style, int id, HFONT font) {
    auto child = CreateWindowW(type, label, WS_CHILD | WS_VISIBLE | style,
        0,0,1,1,parent,reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),GetModuleHandleW(nullptr),nullptr);
    SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    return child;
}
LRESULT CALLBACK proc(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        uiFont = CreateFontW(-17,0,0,0,FW_SEMIBOLD,0,0,0,DEFAULT_CHARSET,0,0,0,0,L"Segoe UI");
        fixedFont = CreateFontW(-16,0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,0,0,L"Consolas");
        status = control(w,L"STATIC",L"",SS_CENTERIMAGE,0,uiFont);
        refresh = control(w,L"BUTTON",L"&Atualizar",WS_TABSTOP,refreshId,uiFont);
        save = control(w,L"BUTTON",L"&Salvar TXT",WS_TABSTOP,saveId,uiFont);
        output = control(w,L"EDIT",L"",ES_MULTILINE|ES_READONLY|WS_VSCROLL|ES_AUTOVSCROLL|WS_TABSTOP,103,fixedFont);
        if (!status || !refresh || !save || !output) return -1;
        SendMessageW(output, EM_SETLIMITTEXT, 0, 0);
        SendMessageW(output, EM_SETMARGINS, EC_LEFTMARGIN|EC_RIGHTMARGIN, MAKELPARAM(14,14));
        begin(w);
        return 0;
    case WM_GETMINMAXINFO:
        reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {640,360};
        return 0;
    case WM_SIZE: {
        if (wp == SIZE_MINIMIZED) return 0;
        int width = LOWORD(lp);
        MoveWindow(status,16,12,width-290,36,TRUE);
        MoveWindow(refresh,width-264,12,116,36,TRUE);
        MoveWindow(save,width-140,12,124,36,TRUE);
        MoveWindow(output,16,60,width-32,HIWORD(lp)-76,TRUE);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        auto dc = reinterpret_cast<HDC>(wp);
        SetTextColor(dc, RGB(205,244,233));
        SetBkColor(dc, RGB(18,36,47));
        SetDCBrushColor(dc, RGB(18,36,47));
        return reinterpret_cast<LRESULT>(GetStockObject(DC_BRUSH));
    }
    case WM_TIMER:
        if (!pending.valid()) return 0;
        if (pending.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready) {
            return 0;
        }
        KillTimer(w,1);
        try {
            auto s = pending.get();
            report = L"NetCheck RRS  0.1.0    |    " + timestamp() + L" (hora local)\r\n\r\n" + s.render();
            SetWindowTextW(output, report.c_str());
            SetWindowTextW(status,L"NETCHECK   /   Offline   •   Somente leitura");
            EnableWindow(save, TRUE);
        } catch (...) {
            SetWindowTextW(status,L"Falha na coleta");
            SetWindowTextW(output,L"Tente atualizar o diagnóstico.");
        }
        EnableWindow(refresh, TRUE);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == refreshId && IsWindowEnabled(refresh)) begin(w);
        if (LOWORD(wp) == saveId && IsWindowEnabled(save)) exportReport(w);
        return 0;
    case WM_DESTROY:
        DeleteObject(uiFont);
        DeleteObject(fixedFont);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w,msg,wp,lp);
}
}
int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR cmd, int show) {
    if (wcscmp(cmd,L"--self-test") == 0) {
        auto s = collect();
        return s.networkError.empty() && s.tcpError.empty() && !s.defender.empty() ? 0 : 1;
    }
    WNDCLASSW wc{};
    wc.hInstance = instance;
    wc.lpfnWndProc = proc;
    wc.lpszClassName = L"NetCheckRRS";
    wc.hCursor = LoadCursorW(nullptr,IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(18,36,47));
    if (!RegisterClassW(&wc)) return 1;
    HWND w = CreateWindowW(wc.lpszClassName,L"NetCheck RRS  |  Rapid Response System  •  0.1.0",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,CW_USEDEFAULT,940,640,nullptr,nullptr,instance,nullptr);
    if (!w) return 1;
    ShowWindow(w,show);
    MSG m{};
    while (GetMessageW(&m,nullptr,0,0) > 0) {
        if (!IsDialogMessageW(w,&m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    return 0;
}
