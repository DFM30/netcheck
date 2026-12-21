#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <mutex>
#include <thread>
#include "network.hpp"
#include "report.hpp"
#include "demo.hpp"
#include "gui_model.hpp"

using namespace rrs;
using namespace std::chrono;
namespace {
constexpr UINT WM_EVENT = WM_APP + 1;
constexpr int START = 101, STOP = 102, DIAG = 103, DEMO = 104, DNS = 105;
constexpr COLORREF bg = RGB(241,245,249), ink = RGB(15,23,42), muted = RGB(71,85,105);
constexpr COLORREF green = RGB(21,128,61), red = RGB(185,28,28), blue = RGB(29,78,216);
enum class Mode { monitor, diagnosis, demo, flush };
enum class Kind { ping, diagnosis, line, done };
struct Event {
    Kind kind;
    Check check{};
    Diagnosis diagnosis{};
    bool active = false;
    std::string text;
};

std::wstring wide(const std::string& s) {
    if (s.empty()) return L"";
    int count = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (count <= 0) return L"[texto inválido]";
    std::wstring result(static_cast<size_t>(count), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), result.data(), count);
    return result;
}
std::wstring check_text(const Check& c) {
    switch (c.state) {
        case State::ok: return L"OK";
        case State::fail: return L"FALHA";
        case State::unavailable: return L"INDISPONÍVEL";
        case State::error: return L"ERRO";
        case State::hop_reached: return L"SALTO RESPONDEU";
        case State::no_response: return L"SEM RESPOSTA";
        case State::destination_reached: return L"DESTINO ALCANÇADO";
    }
    return L"--";
}
COLORREF state_color(State state) {
    if (state == State::ok || state == State::destination_reached) return green;
    if (state == State::fail || state == State::error) return red;
    return muted;
}
void fill(HDC dc, RECT r, COLORREF color) {
    HBRUSH brush = CreateSolidBrush(color);
    FillRect(dc, &r, brush);
    DeleteObject(brush);
}
void draw(HDC dc, RECT r, const std::wstring& text, HFONT font, COLORREF color,
          UINT flags = DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX) {
    auto old = SelectObject(dc, font);
    SetTextColor(dc, color);
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, text.c_str(), static_cast<int>(text.size()), &r, flags);
    SelectObject(dc, old);
}

class App {
public:
    HWND window{}, log{}, buttons[5]{};
    HFONT regular{}, title{}, metric{}, caption_font{}, mono{};
    Dashboard model;
    std::wstring status = L"Aguardando diagnóstico";
    bool running = false, closing = false, simulated = false, self_test = false;
    int exit_code = 0;
    std::thread worker;
    std::atomic<bool> stop{false};
    std::mutex mutex;
    std::deque<Event> queue;
    void send(Event event) {
        { std::lock_guard<std::mutex> lock(mutex); queue.push_back(std::move(event)); }
        PostMessageW(window, WM_EVENT, 0, 0);
    }
    void line(std::string message) {
        Event e{Kind::line}; e.text = timestamp() + "  " + message; send(std::move(e));
    }
    void probe(Report& report, Monitor& m, Check check) {
        auto event = m.update(check.state);
        report.record("ping", check, event);
        Event e{Kind::ping}; e.check = std::move(check); e.active = m.active; e.text = std::move(event);
        send(std::move(e));
    }
    void diagnosis(Report& report, Diagnosis d) {
        report.diagnosis(d);
        Event e{Kind::diagnosis}; e.diagnosis = std::move(d); send(std::move(e));
    }
    void run(Mode mode) {
        bool failed = false;
        try {
            Report report(mode == Mode::demo ? "netcheck-gui-demo.csv" : "netcheck-gui.csv");
            Monitor m;
            if (mode == Mode::demo) {
                for (State s : {State::ok, State::fail, State::fail, State::fail, State::fail, State::ok}) {
                    if (stop) break;
                    bool before = m.active;
                    probe(report, m, {s, "Simulação 1.1.1.1", s == State::ok ? 12 : -1});
                    if (!before && m.active) diagnosis(report, demo_diagnosis());
                    if (before && !m.active) {
                        auto recovered = demo_diagnosis();
                        recovered.internet = {State::ok, "Simulação", 12};
                        recovered.dns = {State::ok, "Simulação"};
                        recovered.tcp = {State::ok, "Simulação"};
                        recovered.hops = {{1, "192.0.2.1", {State::hop_reached, "Simulação", 2}},
                                          {2, "1.1.1.1", {State::destination_reached, "Simulação", 12}}};
                        diagnosis(report, std::move(recovered));
                    }
                    for (int i = 0; i < 5 && !stop; ++i) std::this_thread::sleep_for(milliseconds(100));
                }
            } else {
                Network network;
                if (mode == Mode::flush) {
                    bool ok = network.flush_dns();
                    report.record("recovery", {ok ? State::ok : State::error, "Requested DNS cache flush"},
                                  ok ? "ACTION_COMPLETED" : "ACTION_FAILED");
                    line(ok ? "Cache DNS limpo." : "Falha ao limpar cache DNS. Verifique as permissões.");
                    failed = !ok;
                    if (ok && !stop) diagnosis(report, network.diagnose());
                } else if (mode == Mode::diagnosis) {
                    diagnosis(report, network.diagnose(true));
                } else {
                    // Collect a complete baseline first, then sample continuously.
                    diagnosis(report, network.diagnose());
                    auto next_diagnosis = steady_clock::now() + seconds(60);
                    while (!stop) {
                        auto next = steady_clock::now() + seconds(2);
                        bool was_active = m.active;
                        probe(report, m, network.ping("1.1.1.1"));
                        if (!stop && ((!was_active && m.active) || steady_clock::now() >= next_diagnosis)) {
                            diagnosis(report, network.diagnose());
                            next_diagnosis = steady_clock::now() + seconds(60);
                        }
                        while (!stop && steady_clock::now() < next)
                            std::this_thread::sleep_for(milliseconds(100));
                    }
                }
            }
        } catch (const std::exception& e) {
            failed = true;
            line(std::string("ERRO: ") + e.what());
        }
        Event done{Kind::done}; done.text = failed ? "ERROR" : ""; send(std::move(done));
    }
    void controls() {
        for (int i : {0,2,3,4}) EnableWindow(buttons[i], !running && !closing);
        EnableWindow(buttons[1], running && !stop && !closing);
        InvalidateRect(window, nullptr, FALSE);
    }
    void begin(Mode mode) {
        if (running || closing) return;
        model = Dashboard{};
        simulated = mode == Mode::demo;
        status = mode == Mode::demo ? L"Simulação em execução" :
                 mode == Mode::monitor ? L"Monitorando a rede" :
                 mode == Mode::flush ? L"Limpando cache DNS" : L"Executando diagnóstico";
        SetWindowTextW(log, L"");
        stop = false; running = true; controls();
        try { worker = std::thread([this,mode] { run(mode); }); }
        catch (const std::exception& e) { running = false; append(L"ERRO: " + wide(e.what())); status = L"Falha ao iniciar"; controls(); }
    }
    void append(std::wstring text) {
        text += L"\r\n";
        int length = GetWindowTextLengthW(log);
        if (length > 100000) {
            SendMessageW(log, EM_SETSEL, 0, 30000);
            SendMessageW(log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(L""));
            length = GetWindowTextLengthW(log);
        }
        SendMessageW(log, EM_SETSEL, length, length);
        SendMessageW(log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text.c_str()));
        SendMessageW(log, EM_SCROLLCARET, 0, 0);
    }
    void show_diagnosis(const Diagnosis& d) {
        append(L"--- DIAGNÓSTICO ---");
        for (const auto& i : d.interfaces)
            append(wide(i.name + (i.up ? " | UP | " : " | DOWN | ") + i.ipv4 + " | Gateway " + i.gateway));
        auto row = [&](const wchar_t* name, const Check& c) {
            append(std::wstring(name) + L": " + check_text(c) + L" | " + wide(c.detail));
        };
        row(L"Interfaces", d.interfaces_status); row(L"Rota", d.route);
        row(L"Gateway", d.gateway); row(L"Internet", d.internet); row(L"DNS", d.dns); row(L"TCP", d.tcp);
        for (const auto& h : d.hops) {
            append(L"Salto " + std::to_wstring(h.ttl) + L" | " + wide(h.address) + L" | " + check_text(h.check) +
                   (h.check.rtt >= 0 ? L" | " + std::to_wstring(h.check.rtt) + L" ms" : L""));
        }
        append(L"RRS: " + wide(d.classify()) + L" | " + wide(advice(d)));
    }
    void drain() {
        std::deque<Event> incoming;
        { std::lock_guard<std::mutex> lock(mutex); incoming.swap(queue); }
        for (auto& e : incoming) {
            if (e.kind == Kind::ping) {
                append(L"Ping: " + check_text(e.check) + L" | " +
                    (e.check.rtt >= 0 ? std::to_wstring(e.check.rtt) + L" ms" : wide(e.check.detail)) +
                    (e.text.empty() ? L"" : L" | " + wide(e.text)));
                model.update(std::move(e.check), e.active);
            } else if (e.kind == Kind::diagnosis) {
                show_diagnosis(e.diagnosis); model.update(std::move(e.diagnosis));
            } else if (e.kind == Kind::line) append(wide(e.text));
            else {
                if (worker.joinable()) worker.join();
                running = false; status = closing ? L"Encerrando" : stop ? L"Interrompido" : e.text == "ERROR" ? L"Operação falhou" : L"Concluído";
                if (closing || self_test) { exit_code = e.text == "ERROR" ? 1 : 0; DestroyWindow(window); return; }
                controls();
            }
        }
        InvalidateRect(window, nullptr, FALSE);
    }
    void layout() {
        RECT r{}; GetClientRect(window, &r);
        int x = 24;
        const int widths[] = {125,95,145,110,125};
        for (int i=0; i<5; ++i) { MoveWindow(buttons[i], x, 184, widths[i], 34, TRUE); x += widths[i]+8; }
        int left = std::min(320, static_cast<int>(r.right)/3);
        MoveWindow(log, left+36, 265, std::max(100,static_cast<int>(r.right)-left-60),
                   std::max(60,static_cast<int>(r.bottom)-310), TRUE);
        InvalidateRect(window, nullptr, TRUE);
    }
    void paint() {
        PAINTSTRUCT ps{}; HDC dc = BeginPaint(window,&ps);
        RECT r{}; GetClientRect(window,&r); fill(dc,r,bg);
        int w = r.right;
        draw(dc,{24,12,w-24,48},L"NetCheck RRS",title,ink);
        draw(dc,{24,48,w-24,74},L"Rapid Response System  •  v0.3.0 Alpha",regular,muted);
        draw(dc,{24,78,w-24,102},status + (simulated ? L"  |  DADOS SIMULADOS" : L""),regular,simulated?blue:ink);
        int cw = (w-48-3*12)/4;
        const std::wstring labels[] = {L"LATÊNCIA",L"INTERFACE ATIVA*",L"GATEWAY",L"ROTA (TRACE)"};
        const std::wstring values[] = {wide(model.latency()),wide(model.adapter()),wide(model.gateway_latency()),wide(model.trace())};
        for(int i=0;i<4;++i) {
            int x=24+i*(cw+12);
            fill(dc,{x,110,x+cw,174},RGB(255,255,255));
            draw(dc,{x+12,116,x+cw-8,136},labels[i],caption_font,muted);
            draw(dc,{x+12,136,x+cw-8,166},values[i],metric,i==0&&model.alert?red:ink);
        }
        int left=std::min(320,w/3);
        draw(dc,{24,230,left+24,259},L"Último diagnóstico",metric,ink);
        draw(dc,{left+36,230,w-24,259},L"Histórico da sessão",metric,ink);
        fill(dc,{24,265,left+24,r.bottom-45},RGB(255,255,255));
        const wchar_t* names[]={L"Interfaces",L"Rota IPv4",L"Gateway",L"Internet",L"DNS",L"TCP"};
        for(int i=0;i<6;++i) {
            int y=273+i*38;
            const Check* c=nullptr;
            if (model.last) {
                const auto& d=*model.last;
                const Check* checks[]={&d.interfaces_status,&d.route,&d.gateway,&d.internet,&d.dns,&d.tcp};
                c=checks[i];
            }
            draw(dc,{36,y,left-60,y+30},names[i],regular,ink);
            draw(dc,{left-85,y,left+12,y+30},c?check_text(*c):L"--",caption_font,c?state_color(c->state):muted,
                 DT_RIGHT|DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);
        }
        int y=273+6*38;
        draw(dc,{36,y,left+12,y+28},model.alert?L"ALERTA ICMP ATIVO":L"Incidente ICMP: sem alerta",regular,model.alert?red:green);
        draw(dc,{36,y+28,left+12,y+53},L"Respostas: "+std::to_wstring(model.replies)+L" / "+std::to_wstring(model.samples),caption_font,muted);
        draw(dc,{24,r.bottom-40,w-24,r.bottom-10},L"* Interface ativa estimada. CSV local: "+std::wstring(simulated?L"netcheck-gui-demo.csv":L"netcheck-gui.csv"),caption_font,muted);
        EndPaint(window,&ps);
    }
    bool create(HWND hwnd) {
        window=hwnd;
        regular=CreateFontW(-17,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI");
        title=CreateFontW(-32,0,0,0,FW_BOLD,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI");
        metric=CreateFontW(-21,0,0,0,FW_SEMIBOLD,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI");
        caption_font=CreateFontW(-14,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI");
        mono=CreateFontW(-15,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Consolas");
        const wchar_t* labels[]={L"Monitorar",L"Parar",L"Diagnosticar",L"Simular",L"Limpar DNS"};
        for(int i=0;i<5;++i) {
            buttons[i]=CreateWindowW(L"BUTTON",labels[i],WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_PUSHBUTTON,
                0,0,0,0,hwnd,reinterpret_cast<HMENU>(static_cast<INT_PTR>(START+i)),nullptr,nullptr);
            if(!buttons[i]) return false;
            SendMessageW(buttons[i],WM_SETFONT,reinterpret_cast<WPARAM>(regular),TRUE);
        }
        log=CreateWindowExW(WS_EX_CLIENTEDGE,L"EDIT",L"",WS_CHILD|WS_VISIBLE|WS_TABSTOP|ES_MULTILINE|
                           ES_READONLY|ES_AUTOVSCROLL|ES_AUTOHSCROLL|WS_VSCROLL|WS_HSCROLL,0,0,0,0,hwnd,nullptr,nullptr,nullptr);
        if(!log) return false;
        SendMessageW(log,WM_SETFONT,reinterpret_cast<WPARAM>(mono),TRUE);
        SendMessageW(log,EM_SETLIMITTEXT,200000,0);
        controls(); layout(); return true;
    }
    ~App() {
        stop=true; if(worker.joinable()) worker.join();
        for(auto font:{regular,title,metric,caption_font,mono}) if(font) DeleteObject(font);
    }
};
LRESULT CALLBACK window_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* app=reinterpret_cast<App*>(GetWindowLongPtrW(hwnd,GWLP_USERDATA));
    if(msg==WM_NCCREATE) {
        app=static_cast<App*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(hwnd,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(app));
    }
    if(!app) return DefWindowProcW(hwnd,msg,wp,lp);
    switch(msg) {
        case WM_CREATE: return app->create(hwnd)?0:-1;
        case WM_GETMINMAXINFO: {
            auto* m=reinterpret_cast<MINMAXINFO*>(lp); m->ptMinTrackSize={820,700}; return 0;
        }
        case WM_SIZE: if(app->log) app->layout(); return 0;
        case WM_ERASEBKGND: return 1;
        case WM_PAINT: app->paint(); return 0;
        case WM_EVENT: app->drain(); return 0;
        case WM_COMMAND:
            if(HIWORD(wp)==BN_CLICKED) {
                switch(LOWORD(wp)) {
                    case START: app->begin(Mode::monitor); break;
                    case STOP: app->stop=true; app->status=L"Parando após a operação em curso"; app->controls(); break;
                    case DIAG: app->begin(Mode::diagnosis); break;
                    case DEMO: app->begin(Mode::demo); break;
                    case DNS: if(MessageBoxW(hwnd,L"Limpar o cache de resolução DNS do Windows? Pode exigir permissão administrativa.",
                                        L"Confirmar recuperação",MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)==IDYES) app->begin(Mode::flush); break;
                    default: break;
                }
                return 0;
            }
            break;
        case WM_CLOSE:
            if(app->running) {
                app->closing=true; app->stop=true; app->status=L"Encerrando após a operação em curso"; app->controls();
            } else DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY: PostQuitMessage(app->exit_code); return 0;
        default: break;
    }
    return DefWindowProcW(hwnd,msg,wp,lp);
}
}
int WINAPI WinMain(HINSTANCE instance,HINSTANCE,LPSTR command,int show) {
    App app;
    app.self_test = std::string(command ? command : "") == "--self-test";
    WNDCLASSW wc{}; wc.lpfnWndProc=window_proc; wc.hInstance=instance;
    wc.lpszClassName=L"NetCheckRRSWindow"; wc.hCursor=LoadCursorW(nullptr,MAKEINTRESOURCEW(32512));
    wc.hIcon=LoadIconW(nullptr,MAKEINTRESOURCEW(32512));
    if(!RegisterClassW(&wc)) return 1;
    HWND window=CreateWindowExW(0,wc.lpszClassName,L"NetCheck RRS",WS_OVERLAPPEDWINDOW,
                               CW_USEDEFAULT,CW_USEDEFAULT,1020,760,nullptr,nullptr,instance,&app);
    if(!window) return 1;
    ShowWindow(window,app.self_test ? SW_HIDE : show); UpdateWindow(window);
    if(app.self_test) { app.begin(Mode::demo); if(!app.running) return 1; }
    MSG msg{};
    BOOL result;
    while((result=GetMessageW(&msg,nullptr,0,0))>0) {
        if(!IsDialogMessageW(window,&msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    }
    return result<0?1:static_cast<int>(msg.wParam);
}
#endif
