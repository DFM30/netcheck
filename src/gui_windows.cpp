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
#include "terminal.hpp"
#include "local.hpp"
#include "portable.hpp"
#include "summary.hpp"
#include "protection.hpp"

using namespace rrs;
using namespace std::chrono;
namespace {
constexpr UINT WM_EVENT = WM_APP + 1;
constexpr int START = 101, STOP = 102, DNS = 105, PANEL_PAGE = 201, TERMINAL_PAGE = 202;
constexpr int TOOL_COUNT = 11;
constexpr COLORREF bg=RGB(5,14,13), panel=RGB(11,29,25), rule=RGB(47,108,84);
constexpr COLORREF green=RGB(90,255,158), ink=RGB(212,250,225), muted=RGB(145,193,171);
constexpr COLORREF red=RGB(255,125,112), amber=RGB(255,204,104);
constexpr Command actions[]={Command::monitor,Command::stop,Command::diagnose,Command::simulate,Command::flush,
    Command::hardware,Command::security,Command::antivirus,Command::firewall,Command::summary,Command::folder};
static_assert(sizeof(actions)/sizeof(actions[0])==TOOL_COUNT);
constexpr const wchar_t* tool_labels[]={L"F1 Monitorar",L"F2 Parar",L"F3 Diagnosticar",L"F4 Simular",L"F5 Limpar DNS",
    L"Inventário",L"Segurança",L"Defender",L"Firewall",L"Relatório",L"Pasta"};
enum class Mode { monitor, diagnosis, demo, flush, defender, firewall };
enum class Kind { ping, diagnosis, line, protection, done };
// Offline network fixture, used exclusively by the hidden integration test.
struct TestNetwork {
    Check ping(const std::string&) { return {State::ok,"Test reply",12}; }
    Diagnosis diagnose(bool=false) {
        auto d=demo_diagnosis();
        d.internet={State::ok,"Test reply",12};
        d.dns={State::ok,"Test resolver"};
        d.tcp={State::ok,"Test service"};
        d.hops={{1,"192.0.2.1",{State::hop_reached,"Test",2}},
                {2,"1.1.1.1",{State::destination_reached,"Test",12}}};
        return d;
    }
    bool flush_dns() { return true; }
};
struct Event {
    Kind kind;
    Check check{};
    Diagnosis diagnosis{};
    bool active = false;
    std::string text;
    std::wstring local;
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
    HBRUSH brush=CreateSolidBrush(panel);
    HWND pages[2]{};
    bool terminal_page=false;
    std::deque<std::wstring> history;
    size_t cursor=0;
    std::wstring draft;
    MonitorOptions sampling{};
    HWND window{}, input{}, log{}, buttons[TOOL_COUNT]{};
    HFONT regular{}, title{}, metric{}, caption_font{}, mono{};
    Dashboard model;
    std::wstring status = L"Aguardando diagnóstico";
    bool running = false, closing = false, simulated = false, self_test = false;
    int exit_code = 0;
    int test_phase=0;
    bool fixture=false, test_confirm=false;
    std::wstring last_protection;
    Mode active_mode=Mode::demo;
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
    void inspect(Mode mode) {
        if(running) { append(L"Use parar antes de consultar a proteção."); return; }
        active_mode=mode;
        last_protection.clear();
        status=L"Consultando proteção local";
        running=true; stop=false; controls();
        try {
            worker=std::thread([this,mode] {
                try {
                    auto data=mode==Mode::defender?av_status():fw_status();
                    Event e{Kind::protection};
                    e.local=std::move(data);
                    send(std::move(e));
                } catch(...) {
                    line("Consulta indisponível.");
                    Event done{Kind::done}; done.text="ERROR"; send(std::move(done)); return;
                }
                send(Event{Kind::done});
            });
        } catch(...) { running=false; status=L"Falha ao iniciar consulta"; controls(); }
    }
    template<class Net>
    void run_network(Net& network,Mode mode,Report& report,Monitor& m,bool& failed) {
        if(stop) return;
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
            unsigned probes=0;
            while (!stop) {
                auto next = steady_clock::now() + milliseconds(sampling.interval);
                bool was_active = m.active;
                auto check=network.ping("1.1.1.1");
                failed=failed || check.state==State::error;
                probe(report,m,std::move(check));
                if (!stop && ((!was_active && m.active) || steady_clock::now() >= next_diagnosis)) {
                    diagnosis(report, network.diagnose());
                    next_diagnosis = steady_clock::now() + seconds(60);
                }
                if(sampling.limit && ++probes>=sampling.limit) break;
                while (!stop && steady_clock::now() < next)
                    std::this_thread::sleep_for(milliseconds(100));
            }
        }
    }
    void run(Mode mode) {
        bool failed = false;
        try {
            Report report(mode == Mode::demo ? "netcheck-gui-demo.csv" : fixture ? "netcheck-test.csv" : "netcheck-gui.csv");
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
            } else if(fixture) {
                TestNetwork network;
                run_network(network,mode,report,m,failed);
            } else {
                Network network;
                run_network(network,mode,report,m,failed);
            }
        } catch (const std::exception& e) {
            failed = true;
            line(std::string("ERRO: ") + e.what());
        }
        Event done{Kind::done}; done.text = failed ? "ERROR" : ""; send(std::move(done));
    }
    void controls() {
        for(int i:{0,2,3,4,7,8}) EnableWindow(buttons[i],!running && !closing);
        for(int i:{5,6,9,10}) EnableWindow(buttons[i],!closing);
        EnableWindow(buttons[1], running && !stop && !closing);
        InvalidateRect(window, nullptr, FALSE);
    }
    void begin(Mode mode) {
        if (running || closing) return;
        active_mode=mode;
        fixture=self_test && mode!=Mode::demo;
        latest.clear();
        model = Dashboard{};
        simulated = mode == Mode::demo || fixture;
        status = mode == Mode::demo ? L"Simulação em execução" :
                 mode == Mode::monitor ? L"Monitorando a rede" :
                 mode == Mode::flush ? L"Limpando cache DNS" : L"Executando diagnóstico";
        append(L"--- " + status + L" ---");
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
    std::string latest;
    void save_summary(const Diagnosis& d) {
        latest=technical_report(d,simulated,timestamp());
        const char* path=fixture?"netcheck-test.txt":simulated?"netcheck-demo.txt":"netcheck-rede.txt";
        std::ofstream file(path,std::ios::app);
        file<<latest;
        file.close();
        if(!file) append(L"Falha ao gravar relatório em "+wide(path));
        else append(L"Relatório anexado a "+wide(path));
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
                show_diagnosis(e.diagnosis); save_summary(e.diagnosis); model.update(std::move(e.diagnosis));
            } else if (e.kind == Kind::line) append(wide(e.text));
            else if(e.kind==Kind::protection) { last_protection=e.local; append(e.local); }
            else {
                if (worker.joinable()) worker.join();
                running = false; status = closing ? L"Encerrando" : stop ? L"Interrompido" : e.text == "ERROR" ? L"Operação falhou" : L"Concluído";
                if(closing) { exit_code=e.text=="ERROR"?1:0; DestroyWindow(window); return; }
                controls();
                if(self_test) { advance_test(e.text!="ERROR"); return; }
            }
        }
        InvalidateRect(window, nullptr, FALSE);
    }
    void help() {
        append(L"NETCHECK  /  Comandos PT | EN");
        for(const auto& entry:commands)
            append(std::wstring(entry.pt)+L" | "+entry.en+L"  -- "+entry.description);
        append(L"monitorar 5000 12 | monitor 5000 12  -- 12 pings / 5000 ms");
        append(L"cls = limpar tela / clear; ? = ajuda / help; F1-F5; Ctrl+Tab");
    }
    void select_page(bool terminal) {
        terminal_page=terminal;
        for(auto b:buttons) ShowWindow(b,terminal?SW_HIDE:SW_SHOWNA);
        for(auto p:pages) InvalidateRect(p,nullptr,TRUE);
        layout();
        SetFocus(input);
    }
    void execute(Command cmd,MonitorOptions options={}) {
        if (closing) return;
        if (cmd == Command::hardware) { append(inventory()); return; }
        if (cmd == Command::security) { append(security_summary()); return; }
        if (cmd == Command::antivirus) { inspect(Mode::defender); return; }
        if (cmd == Command::firewall) { inspect(Mode::firewall); return; }
        if (cmd == Command::summary) { append(latest.empty()?L"Execute diagnosticar ou simular.":wide(latest)); return; }
        if (cmd == Command::folder) { std::error_code ec; auto path=std::filesystem::current_path(ec); append(ec?L"Pasta indisponível":path.wstring()); return; }
        if (cmd == Command::panelView) { select_page(false); return; }
        if (cmd == Command::termView) { select_page(true); return; }
        if (cmd == Command::state) { append(status+L" | Respostas: "+std::to_wstring(model.replies)+L"/"+std::to_wstring(model.samples)+L" | RTT: "+wide(model.latency())); return; }
        if (cmd == Command::version) { append(L"NetCheck RRS 1.0.1"); return; }
        if (cmd == Command::help) { help(); return; }
        if (cmd == Command::clear) { SetWindowTextW(log,L""); return; }
        if (cmd == Command::unknown) { append(L"Comando desconhecido / Unknown command. ajuda | help"); return; }
        if (cmd == Command::stop) {
            if (!running) { append(L"Nenhuma operação em curso."); return; }
            stop=true; status=L"Parando após a operação em curso"; controls(); return;
        }
        if (running) { append(L"Operação em curso. Use parar ou aguarde."); return; }
        switch(cmd) {
            case Command::monitor: sampling=options; begin(Mode::monitor); break;
            case Command::diagnose: begin(Mode::diagnosis); break;
            case Command::simulate: begin(Mode::demo); break;
            case Command::flush:
                if (self_test?test_confirm:MessageBoxW(window,L"Limpar o cache DNS do Windows? Pode exigir permissão administrativa.",
                                L"Confirmar recuperação",MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)==IDYES)
                    begin(Mode::flush);
                else append(L"Limpeza cancelada.");
                break;
            default: break;
        }
    }
    bool key(const MSG& msg) {
        if (msg.message!=WM_KEYDOWN) return false;
        if(msg.wParam==VK_TAB && (GetKeyState(VK_CONTROL)&0x8000)) {
            execute(terminal_page?Command::panelView:Command::termView);
            return true;
        }
        if (msg.wParam>=VK_F1 && msg.wParam<=VK_F5) {
            if (!(msg.lParam & (1L<<30))) execute(actions[msg.wParam-VK_F1]);
            return true;
        }
        if (msg.hwnd!=input) return false;
        wchar_t buf[81]{};
        if(msg.wParam==VK_ESCAPE) {
            cursor=history.size();
            SetWindowTextW(input,L"");
            return true;
        }
        if(msg.wParam==VK_UP || msg.wParam==VK_DOWN) {
            if(cursor==history.size()) { GetWindowTextW(input,buf,81); draft=buf; }
            if(msg.wParam==VK_UP && cursor) --cursor;
            if(msg.wParam==VK_DOWN && cursor<history.size()) ++cursor;
            const auto& text=cursor==history.size()?draft:history[cursor];
            SetWindowTextW(input,text.c_str());
            SendMessageW(input,EM_SETSEL,text.size(),static_cast<LPARAM>(text.size()));
            return true;
        }
        if(msg.wParam!=VK_RETURN) return false;
        if(GetWindowTextW(input,buf,81)) {
            SetWindowTextW(input,L"");
            MonitorOptions options;
            auto cmd=parse_command(buf,&options);
            if(cmd!=Command::unknown && (history.empty() || history.back()!=buf)) {
                if(history.size()>=50) history.pop_front();
                history.emplace_back(buf);
            }
            cursor=history.size();
            append(std::wstring(L"rrs> ")+buf);
            execute(cmd,options);
        }
        return true;
    }
    void button(const DRAWITEMSTRUCT& item) {
        auto dc=item.hDC;
        bool disabled=item.itemState & ODS_DISABLED;
        bool active=!disabled && (item.itemState & (ODS_SELECTED|ODS_FOCUS));
        if(item.CtlID==PANEL_PAGE || item.CtlID==TERMINAL_PAGE)
            active=terminal_page==(item.CtlID==TERMINAL_PAGE);
        COLORREF color=disabled?RGB(113,142,130):item.CtlID==STOP?red:item.CtlID==DNS?amber:green;
        auto r=item.rcItem;
        fill(dc,r,color);
        InflateRect(&r,-1,-1);
        fill(dc,r,active?color:panel);
        wchar_t label[40]{};
        GetWindowTextW(item.hwndItem,label,40);
        draw(dc,r,label,regular,active?bg:color,DT_CENTER|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS);
        if(item.itemState&ODS_FOCUS) { InflateRect(&r,-3,-3); DrawFocusRect(dc,&r); }
    }
    void layout() {
        RECT r{}; GetClientRect(window, &r);
        int w=r.right, h=r.bottom, left=std::min(320,w/3);
        auto row=[&](int first,int count,int y) {
            int available=w-40-(count-1)*8;
            for(int i=0;i<count;++i) {
                int x=20+available*i/count+i*8;
                int width=available*(i+1)/count-available*i/count;
                MoveWindow(buttons[first+i],x,y,std::max(1,width),32,TRUE);
            }
        };
        row(0,5,154); row(5,6,194);
        MoveWindow(pages[0],w-296,51,126,28,TRUE);
        MoveWindow(pages[1],w-162,51,142,28,TRUE);
        if(terminal_page) MoveWindow(log,30,121,std::max(1,w-60),std::max(1,h-213),TRUE);
        else MoveWindow(log,left+44,270,std::max(1,w-left-72),std::max(1,h-360),TRUE);
        MoveWindow(input,88,h-66,w-120,24,TRUE);
        InvalidateRect(window,nullptr,TRUE);
    }
    void paint() {
        PAINTSTRUCT ps{}; HDC dc=BeginPaint(window,&ps);
        RECT r{}; GetClientRect(window,&r); fill(dc,r,bg);
        int w=r.right,h=r.bottom,left=std::min(320,w/3);
        draw(dc,{20,7,335,46},L">_ NETCHECK RRS",title,green);
        draw(dc,{340,9,w-20,46},L"RAPID RESPONSE SYSTEM  //  v1.0.1",mono,muted,DT_RIGHT|DT_VCENTER|DT_SINGLELINE);
        fill(dc,{20,47,w-20,48},rule);
        draw(dc,{20,49,w-304,80},(simulated?L"[ SIMULAÇÃO ]  ":L"[ IPv4 ]  ")+status,regular,simulated?amber:ink);
        if(terminal_page) {
            draw(dc,{20,82,w-20,111},L"// TERMINAL LOCAL    ajuda | help     ↑ ↓  /  histórico     Ctrl+Tab  /  painel",mono,muted);
            fill(dc,{20,111,w-20,h-82},panel);
        } else {
        const wchar_t* labels[]={L"LATÊNCIA",L"INTERFACE ATIVA*",L"GATEWAY",L"ROTA / TRACE"};
        const std::wstring values[]={wide(model.latency()),wide(model.adapter()),wide(model.gateway_latency()),wide(model.trace())};
        for(int i=0;i<4;++i) {
            int x=20+i*(w-32)/4,end=12+(i+1)*(w-32)/4;
            fill(dc,{x,82,end,146},panel);
            fill(dc,{x,82,x+2,146},i==0&&model.alert?red:rule);
            draw(dc,{x+12,86,end-6,108},labels[i],caption_font,muted);
            draw(dc,{x+12,108,end-6,140},values[i],metric,i==0&&model.alert?red:ink);
        }
        draw(dc,{20,228,left+20,262},L"// ÚLTIMO DIAGNÓSTICO",regular,green);
        draw(dc,{left+36,228,w-20,262},L"// HISTÓRICO DA SESSÃO",regular,green);
        fill(dc,{20,262,left+20,h-82},panel);
        fill(dc,{left+36,262,w-20,h-82},panel);
        const wchar_t* names[]={L"Interfaces",L"Rota IPv4",L"Gateway",L"Internet",L"DNS",L"TCP"};
        int step=std::min(40,(h-356)/8);
        for(int i=0;i<6;++i) {
            int y=268+i*step;
            const Check* c=nullptr;
            if(model.last) {
                const auto& d=*model.last;
                const Check* checks[]={&d.interfaces_status,&d.route,&d.gateway,&d.internet,&d.dns,&d.tcp};
                c=checks[i];
            }
            draw(dc,{32,y,140,y+step},names[i],regular,ink);
            draw(dc,{140,y,left+8,y+step},c?check_text(*c):L"--",mono,c?state_color(c->state):muted,
                 DT_RIGHT|DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);
        }
        int y=268+6*step;
        fill(dc,{32,y,left+8,y+1},rule);
        draw(dc,{32,y,left+8,y+step},!model.samples?L"ICMP / sem amostras":model.alert?L"ICMP / ALERTA ATIVO":L"ICMP / sem alerta",
             regular,!model.samples?muted:model.alert?red:green);
        draw(dc,{32,y+step,left+8,y+2*step},L"Respostas: "+std::to_wstring(model.replies)+L" / "+std::to_wstring(model.samples),mono,muted);
        }
        fill(dc,{20,h-74,w-20,h-34},rule);
        fill(dc,{21,h-73,w-21,h-35},panel);
        draw(dc,{32,h-74,88,h-34},L"rrs>",metric,green);
        draw(dc,{20,h-33,w-20,h},L"F1-F5  |  ajuda/help  |  * Interface estimada  |  CSV: "+std::wstring(simulated?L"netcheck-gui-demo.csv":L"netcheck-gui.csv"),caption_font,muted);
        EndPaint(window,&ps);
    }
    bool create(HWND hwnd) {
        window=hwnd;
        regular=CreateFontW(-17,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Consolas");
        title=CreateFontW(-32,0,0,0,FW_BOLD,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Consolas");
        metric=CreateFontW(-21,0,0,0,FW_SEMIBOLD,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Consolas");
        caption_font=CreateFontW(-14,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Consolas");
        mono=CreateFontW(-15,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Consolas");
        for(int i=0;i<TOOL_COUNT;++i) {
            buttons[i]=CreateWindowW(L"BUTTON",tool_labels[i],WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_OWNERDRAW,
                0,0,0,0,hwnd,reinterpret_cast<HMENU>(static_cast<INT_PTR>(START+i)),nullptr,nullptr);
            if(!buttons[i]) return false;
            SendMessageW(buttons[i],WM_SETFONT,reinterpret_cast<WPARAM>(regular),TRUE);
        }
        log=CreateWindowExW(0,L"EDIT",L"",WS_CHILD|WS_VISIBLE|WS_TABSTOP|ES_MULTILINE|
                           ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL,0,0,0,0,hwnd,nullptr,nullptr,nullptr);
        if(!log) return false;
        SendMessageW(log,WM_SETFONT,reinterpret_cast<WPARAM>(mono),TRUE);
        SendMessageW(log,EM_SETLIMITTEXT,200000,0);
        input=CreateWindowW(L"EDIT",L"",WS_CHILD|WS_VISIBLE|WS_TABSTOP|ES_AUTOHSCROLL,
                            0,0,0,0,hwnd,nullptr,nullptr,nullptr);
        if (!input || !brush) return false;
        SendMessageW(input,WM_SETFONT,reinterpret_cast<WPARAM>(regular),TRUE);
        SendMessageW(input,EM_SETLIMITTEXT,80,0);
        for(int i=0;i<2;++i) {
            pages[i]=CreateWindowW(L"BUTTON",i?L">_ Terminal":L"Painel",WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_OWNERDRAW,
                0,0,0,0,hwnd,reinterpret_cast<HMENU>(static_cast<INT_PTR>(PANEL_PAGE+i)),nullptr,nullptr);
            if(!pages[i]) return false;
            SendMessageW(pages[i],WM_SETFONT,reinterpret_cast<WPARAM>(regular),TRUE);
        }
        controls(); layout(); help(); return true;
    }
    void click(int id) { SendMessageW(window,WM_COMMAND,MAKEWPARAM(id,BN_CLICKED),0); }
    void submit(const wchar_t* command) {
        SetWindowTextW(input,command);
        MSG enter{}; enter.hwnd=input; enter.message=WM_KEYDOWN; enter.wParam=VK_RETURN;
        key(enter);
    }
    std::wstring log_text() {
        int length=GetWindowTextLengthW(log);
        std::wstring text(static_cast<size_t>(length)+1,L'\0');
        GetWindowTextW(log,text.data(),length+1);
        text.resize(length);
        return text;
    }
    bool visible(HWND w) { return (GetWindowLongPtrW(w,GWL_STYLE)&WS_VISIBLE)!=0; }
    bool switch_test() {
        auto before=log_text();
        auto samples=model.samples;
        click(PANEL_PAGE);
        if(terminal_page || !visible(buttons[0])) return false;
        RECT compact{}, expanded{}, restored{};
        GetWindowRect(log,&compact);
        click(TERMINAL_PAGE);
        GetWindowRect(log,&expanded);
        if(!terminal_page || visible(buttons[0]) ||
           expanded.right-expanded.left<=compact.right-compact.left ||
           expanded.bottom-expanded.top<=compact.bottom-compact.top) return false;
        submit(L"dashboard");
        GetWindowRect(log,&restored);
        return !terminal_page && visible(buttons[0]) && model.samples==samples &&
            EqualRect(&compact,&restored) && log_text().find(before)==0;
    }
    bool start_test() {
        if(!switch_test()) return false;
        click(START+5); click(START+6); click(START+9); click(START+10);
        if(log_text().find(L"RAM")==std::wstring::npos || log_text().find(L"Secure Boot")==std::wstring::npos) return false;
        submit(L"terminal");
        if(!terminal_page) return false;
        submit(L"help");
        auto help_text=log_text();
        for(const auto& entry:commands)
            if(help_text.find(std::wstring(entry.pt)+L" | "+entry.en)==std::wstring::npos) return false;
        submit(L"clear");
        if(!log_text().empty()) return false;
        submit(L"version");
        submit(L"inventory");
        submit(L"segurança");
        submit(L"folder");
        submit(L"status");
        submit(L"report");
        auto output=log_text();
        if(output.find(L"1.0.1")==std::wstring::npos || output.find(L"RAM")==std::wstring::npos ||
           output.find(L"Secure Boot")==std::wstring::npos || output.find(L"Respostas:")==std::wstring::npos ||
           output.find(L"Execute diagnosticar")==std::wstring::npos) return false;
        auto count=history.size();
        submit(L"simulate && flush dns");
        if(running || history.size()!=count) return false;
        MSG up{}; up.hwnd=input; up.message=WM_KEYDOWN; up.wParam=VK_UP;
        key(up);
        wchar_t recalled[81]{};
        GetWindowTextW(input,recalled,81);
        if(std::wstring(recalled)!=L"report") return false;
        submit(L"flush dns"); // confirmation denied: no worker and no network change
        if(running || log_text().find(L"Limpeza cancelada")==std::wstring::npos) return false;
        test_confirm=true;
        submit(L"limpar dns"); // fixture records action, never clears OS cache
        test_phase=1;
        return running && active_mode==Mode::flush;
    }
    void advance_test(bool ok) {
        auto fail=[&]{
            std::ofstream("netcheck-test-progress.txt",std::ios::app)<<"Failure during integration stage "<<test_phase<<"\n";
            exit_code=1; DestroyWindow(window);
        };
        std::ofstream("netcheck-test-progress.txt",std::ios::app)<<"Completed worker stage "<<test_phase<<"\n";
        if(!ok || running) { fail(); return; }
        switch(test_phase++) {
            case 1:
                if(!model.last || latest.empty()) { fail(); return; }
                submit(L"diagnose");
                if(!running || active_mode!=Mode::diagnosis) fail();
                return;
            case 2:
                if(!model.last || model.trace()!="2 saltos" || !switch_test()) { fail(); return; }
                submit(L"monitor 1000 2");
                if(!running || active_mode!=Mode::monitor || !switch_test()) { fail(); return; }
                submit(L"simulate"); // busy: must preserve the running monitor
                { MSG f4{}; f4.message=WM_KEYDOWN; f4.wParam=VK_F4; key(f4); }
                if(active_mode!=Mode::monitor || IsWindowEnabled(buttons[0]) || !IsWindowEnabled(buttons[1])) fail();
                return;
            case 3:
                if(model.samples!=2 || model.replies!=2 || !switch_test()) { fail(); return; }
                click(START+7); // Defender through dashboard, async real local read
                if(!running || active_mode!=Mode::defender) fail();
                return;
            case 4:
                if(last_protection.empty() || model.samples!=2 || !switch_test()) { fail(); return; }
                submit(L"terminal");
                submit(L"firewall");
                if(!running || active_mode!=Mode::firewall) fail();
                return;
            case 5:
                if(last_protection.empty() || model.samples!=2 || !switch_test()) { fail(); return; }
                click(START+3); // demo through dashboard
                if(!running || !simulated || active_mode!=Mode::demo || !switch_test()) fail();
                return;
            case 6:
                if(model.samples!=6 || model.replies!=2 || model.alert || !model.last ||
                   model.trace()!="2 saltos" || !switch_test()) { fail(); return; }
                submit(L"report");
                if(log_text().find(L"CHECKS_OK")==std::wstring::npos) { fail(); return; }
                submit(L"monitorar 1000 5");
                if(!running || active_mode!=Mode::monitor) { fail(); return; }
                submit(L"stop"); // English stop for Portuguese start
                if(!stop || IsWindowEnabled(buttons[1])) { fail(); return; }
                { MSG f2{}; f2.message=WM_KEYDOWN; f2.wParam=VK_F2; key(f2); }
                return;
            case 7:
                if(status!=L"Interrompido" || running || !IsWindowEnabled(buttons[0])) { fail(); return; }
                exit_code=0; DestroyWindow(window); return;
            default: fail();
        }
    }
    ~App() {
        stop=true; if(worker.joinable()) worker.join();
        if(brush) DeleteObject(brush);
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
            auto* m=reinterpret_cast<MINMAXINFO*>(lp); m->ptMinTrackSize={820,650}; return 0;
        }
        case WM_SIZE: if(app->pages[1] && wp!=SIZE_MINIMIZED) app->layout(); return 0;
        case WM_ERASEBKGND: return 1;
        case WM_PAINT: app->paint(); return 0;
        case WM_EVENT: app->drain(); return 0;
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORSTATIC: {
            auto dc=reinterpret_cast<HDC>(wp);
            SetTextColor(dc,reinterpret_cast<HWND>(lp)==app->input?green:ink);
            SetBkColor(dc,panel);
            return reinterpret_cast<LRESULT>(app->brush);
        }
        case WM_DRAWITEM:
            if((wp>=START && wp<START+TOOL_COUNT) || wp==PANEL_PAGE || wp==TERMINAL_PAGE) { app->button(*reinterpret_cast<DRAWITEMSTRUCT*>(lp)); return TRUE; }
            break;
        case WM_COMMAND:
            if(HIWORD(wp)==BN_CLICKED && (LOWORD(wp)==PANEL_PAGE || LOWORD(wp)==TERMINAL_PAGE)) {
                app->execute(LOWORD(wp)==TERMINAL_PAGE?Command::termView:Command::panelView);
                return 0;
            }
            if(HIWORD(wp)==BN_CLICKED && LOWORD(wp)>=START && LOWORD(wp)<START+TOOL_COUNT) {
                app->execute(actions[LOWORD(wp)-START]);
                SetFocus(app->input);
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
    if(!portable_directory()) {
        MessageBoxW(nullptr,L"Pasta do executável indisponível.",L"NetCheck",MB_ICONERROR);
        return 1;
    }
    App app;
    app.self_test = std::string(command ? command : "") == "--self-test";
    WNDCLASSW wc{}; wc.lpfnWndProc=window_proc; wc.hInstance=instance;
    wc.lpszClassName=L"NetCheckRRSWindow"; wc.hCursor=LoadCursorW(nullptr,MAKEINTRESOURCEW(32512));
    wc.hIcon=LoadIconW(nullptr,MAKEINTRESOURCEW(32512));
    if(!RegisterClassW(&wc)) return 1;
    HWND window=CreateWindowExW(0,wc.lpszClassName,L"NetCheck RRS",WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
                               CW_USEDEFAULT,CW_USEDEFAULT,1020,700,nullptr,nullptr,instance,&app);
    if(!window) return 1;
    ShowWindow(window,app.self_test ? SW_HIDE : show); UpdateWindow(window);
    if(app.self_test && !app.start_test()) { std::ofstream("netcheck-test-progress.txt")<<"Initial UI checks failed\n"; DestroyWindow(window); return 1; }
    if(!app.self_test) SetFocus(app.input);
    MSG msg{};
    BOOL result;
    while((result=GetMessageW(&msg,nullptr,0,0))>0) {
        if(app.key(msg)) continue;
        if(!IsDialogMessageW(window,&msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    }
    return result<0?1:static_cast<int>(msg.wParam);
}
#endif
