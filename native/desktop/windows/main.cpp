#include "platform.h"

#include <winrt/Windows.UI.ViewManagement.h>
#include <optional>
namespace desktop {
using namespace winrt;
using namespace winrt::Microsoft::UI::Xaml;
using namespace winrt::Microsoft::UI::Xaml::Controls;
using namespace winrt::Windows::Data::Json;
using namespace winrt::Windows::Foundation;
using Brush = Media::SolidColorBrush;
using winrt::Microsoft::UI::Dispatching::DispatcherQueue;
using Action = std::function<void()>;
using Callback = std::function<void(IJsonValue const &)>;
using namespace std::literals;
using std::to_wstring;
using std::wstring;
using Json = winrt::Windows::Data::Json::JsonObject;
using Array = winrt::Windows::Data::Json::JsonArray;
using Value = winrt::Windows::Data::Json::JsonValue;
using Kind = winrt::Windows::Data::Json::JsonValueType;
using Color = winrt::Windows::UI::Color;

static IJsonValue field(Json const &row, hstring const &name) {
    return row.HasKey(name) ? row.Lookup(name) : Value::CreateNullValue();
}
static Json object(Json const &row, hstring const &key) {
    auto v = field(row, key);
    return v.ValueType() == Kind::Object ? v.GetObject() : Json{};
}
static Array array(Json const &row, hstring const &key) {
    auto v = field(row, key);
    return v.ValueType() == Kind::Array ? v.GetArray() : Array{};
}
static wstring text(Json const &row, hstring const &key, wstring fallback = L"") {
    auto v = field(row, key);
    if (v.ValueType() == Kind::String)
        return wstring(v.GetString());
    if (v.ValueType() == Kind::Number)
        return wstring(v.Stringify());
    return fallback;
}
static bool flag(Json const &row, hstring const &key) {
    auto v = field(row, key);
    return v.ValueType() == Kind::Boolean && v.GetBoolean();
}
static Json with(hstring const &key, std::wstring_view str) {
    Json result;
    result.Insert(key, Value::CreateStringValue(str));
    return result;
}
static Json enabled(bool setting) {
    Json result;
    result.Insert(L"enabled", Value::CreateBooleanValue(setting));
    return result;
}
static Color rgb(unsigned n, uint8_t alpha = 255) {
    return Color{alpha, static_cast<uint8_t>(n >> 16), static_cast<uint8_t>(n >> 8),
                 static_cast<uint8_t>(n)};
}
static wstring rate(Json const &row, hstring const &key) {
    auto v = field(row, key);
    if (v.ValueType() != Kind::Number)
        return L"—";
    double bytes = v.GetNumber();
    if (bytes >= 1048576)
        return std::format(L"{:.2f} MiB/s", bytes / 1048576);
    if (bytes >= 1024)
        return std::format(L"{:.2f} KiB/s", bytes / 1024);
    return std::format(L"{:.0f} B/s", bytes);
}
static DispatcherQueue queue{nullptr};
static void deliver(std::string const &data);
static bool notify(uint8_t const *bytes, size_t count) noexcept {
    try {
        return queue.TryEnqueue(
            [copy = std::string(reinterpret_cast<char const *>(bytes), count)] { deliver(copy); });
    } catch (std::exception const &error) {
        OutputDebugStringA(error.what());
        return false;
    } catch (hresult_error const &error) {
        OutputDebugStringW(error.message().c_str());
        return false;
    }
}
static bool schedule(void (*run)(uintptr_t), uintptr_t context) noexcept {
    try {
        return queue.TryEnqueue([run, context] { run(context); });
    } catch (hresult_error const &error) {
        OutputDebugStringW(error.message().c_str());
        return false;
    }
}
struct Shell;
static Shell *owner{};
static LRESULT CALLBACK message(HWND, UINT, WPARAM, LPARAM);
struct Shell {
    Window window{};
    Grid root{};
    StackPanel body{}, nav{};
    ScrollViewer scroll{};
    TextBlock warning{}, up{}, down{}, status{}, clock{};
    TextBlock readUp{nullptr}, readDown{nullptr}, count{nullptr};
    Canvas chart{nullptr};
    DispatcherTimer timer{};
    HWND hwnd{};
    WNDPROC original{};
    NOTIFYICONDATAW tray{};
    Json engine{}, runtime{}, settings{}, profiles{}, controller{}, providers{}, rules{}, report{},
        stream{}, logStream{}, frame{};
    Array trayRows{};
    Json update{}, probeResult{};
    std::optional<double> revision;
    unsigned networkGeneration{};
    bool pauseLogs{}, logChanged{}, refreshing{}, repeatRefresh{}, editing{}, readingRevision{};
    bool canSwitch() const {
        auto mode = text(object(object(engine, L"snapshot"), L"state"), L"state");
        return ready && !editing && (connected || mode == L"off");
    }
    void invalidate() {
        ++networkGeneration;
        stale = report.HasKey(L"services");
        reveal = false;
        probeResult = Json{};
        revision.reset();
    }
    void checkedProbe(wstring const &command, Json const &args);
    void showProbe();
    void profileActions(StackPanel const &rows, Json const &p);
    void credentials(wstring const &id, Array const &entries);
    void updateControls(StackPanel const &row);
    void savedGroups(wstring const &id);
    void clearStreams() {
        stream = Json{};
        logStream = Json{};
        frame = Json{};
        selection.clear();
    }
    std::vector<wstring> logs;
    struct Pending {
        Callback complete;
        Action failed;
    };
    std::map<uint64_t, Pending> pending;
    std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();
    std::chrono::steady_clock::time_point lastFrame{};
    uint64_t sequence{};
    bool dark{}, ready{}, connected{}, tunnel{}, proxy{}, diagnostic{}, generalSettings{}, checking{},
        reveal{}, stale{}, closing{}, paused{};
    unsigned page{};
    wstring query, selection, checkId;
    const std::vector<wstring> titles{L"常规", L"代理", L"配置文件", L"提供者",    L"日志",
                                      L"连接", L"规则", L"设置",     L"关于与反馈"};
    const std::vector<wstring> symbols{L"\uE80F", L"\uE774", L"\uE8A5", L"\uE716", L"\uEA37",
                                       L"\uE71B", L"\uEA18", L"\uE713", L"\uE946"};
    Color ink() const {
        return rgb(dark ? 0xeff5ff : 0x192c4d);
    }
    Color muted() const {
        return rgb(dark ? 0xa9bfdc : 0x537095);
    }
    Color blue() const {
        return rgb(dark ? 0x80bcff : 0x146be4);
    }
    static StackPanel stack(double gap = 10, bool horizontal = false) {
        StackPanel panel;
        panel.Spacing(gap);
        if (horizontal)
            panel.Orientation(Orientation::Horizontal);
        return panel;
    }
    static void add(StackPanel const &parent, UIElement const &item) {
        parent.Children().Append(item);
    }
    TextBlock label(wstring const &s, double size = 14, bool strong = false, bool secondary = false) const {
        TextBlock t;
        t.Text(s);
        t.FontSize(size);
        auto face = text(object(settings, L"settings"), L"font_family");
        if (face == L"Segoe UI" || face == L"Consolas")
            t.FontFamily(Media::FontFamily(face));
        t.Foreground(Brush(secondary ? muted() : ink()));
        t.VerticalAlignment(VerticalAlignment::Center);
        t.TextTrimming(TextTrimming::CharacterEllipsis);
        if (strong)
            t.FontWeight(winrt::Windows::UI::Text::FontWeight{650});
        return t;
    }
    Border panel(UIElement const &child, double padding = 18) const {
        Border b;
        b.Child(child);
        b.Padding(Thickness{padding, padding, padding, padding});
        b.CornerRadius(CornerRadius{18, 18, 18, 18});
        b.Background(Brush(dark ? rgb(0x12253e, 230) : rgb(0xffffff, 200)));
        b.BorderThickness(Thickness{1, 1, 1, 1});
        b.BorderBrush(Brush(dark ? rgb(0x345372) : rgb(0xc9ddf6)));
        return b;
    }
    static Grid columns(UIElement const &a, UIElement const &b, double size, bool left = false) {
        Grid grid;
        grid.ColumnSpacing(14);
        for (bool first : {true, false}) {
            ColumnDefinition c;
            bool px = first == left;
            c.Width(GridLength{px ? size : 1, px ? GridUnitType::Pixel : GridUnitType::Star});
            grid.ColumnDefinitions().Append(c);
        }
        Grid::SetColumn(b.as<FrameworkElement>(), 1);
        grid.Children().Append(a);
        grid.Children().Append(b);
        return grid;
    }
    Button button(wstring const &title, Action action, bool primary = false) {
        Button b;
        b.Content(box_value(hstring(title)));
        b.CornerRadius(CornerRadius{16, 16, 16, 16});
        b.VerticalAlignment(VerticalAlignment::Center);
        if (primary) {
            b.Background(Brush(rgb(0x176de3)));
            b.Foreground(Brush(rgb(0xffffff)));
        }
        b.Click([this, action = std::move(action)](auto &&, auto &&) {
            try {
                action();
            } catch (hresult_error const &e) {
                error(e.message());
            } catch (std::exception const &e) {
                error(to_hstring(e.what()));
            }
        });
        return b;
    }
    void error(std::wstring_view msg) {
        warning.Text(msg);
        warning.Visibility(Visibility::Visible);
    }
    void call(wstring const &name, Json const &args = Json{}, Callback result = {}, Action failure = {}) {
        auto id = ++sequence;
        auto packet = with(L"command", name);
        packet.Insert(L"args", args);
        auto bytes = to_string(packet.Stringify());
        pending.emplace(id, Pending{std::move(result), std::move(failure)});
        if (!cfw_call(id, reinterpret_cast<uint8_t const *>(bytes.data()), bytes.size())) {
            auto entry = pending.extract(id);
            if (entry.mapped().failed)
                entry.mapped().failed();
            error(L"请求未被接收 · " + name);
        }
    }
    void mutate(wstring const &name, Json const &args = Json{}) {
        if (!ready || editing) {
            error(L"上一项操作尚未完成或服务尚未就绪");
            render();
            return;
        }
        editing = true;
        call(
            name, args,
            [this](auto const &) {
                editing = false;
                refresh();
            },
            [this] {
                editing = false;
                render();
            });
    }
    void read(wstring const &name, Json &target, Json const &args = Json{}) {
        auto generation = networkGeneration;
        call(
            name, args,
            [this, &target, generation](IJsonValue const &v) {
                if (generation == networkGeneration) {
                    target = v.GetObject();
                    render();
                }
            },
            [this, &target, generation] {
                if (generation == networkGeneration) {
                    target = Json{};
                    render();
                }
            });
    }
    void receive(Json const &packet);
    void launch();
    void theme();
    void navigate(unsigned target);
    void refresh();
    void render();
    void overview();
    void general();
    void connections();
    void diagnostics();
    void workspace();
    void plot();
    void observe();
    void showTray();
    void loadPage();
    void check(wstring const &command);
    void info(wstring const &title, wstring const &data);
    void input(wstring const &title, wstring const &initial, std::function<void(wstring)> const &save,
               bool multiline = false);
    void confirm(wstring const &title, Action const &success);
    void stat();
    Canvas orb();
    ToggleSwitch toggle(wstring const &title, bool value, std::function<void(bool)> action, bool allowed) {
        ToggleSwitch sw;
        sw.IsOn(value);
        sw.IsEnabled(allowed);
        sw.OnContent(box_value(hstring(title)));
        sw.OffContent(box_value(hstring(title)));
        sw.Toggled([action = std::move(action)](winrt::Windows::Foundation::IInspectable const &source,
                                                auto &&) { action(source.as<ToggleSwitch>().IsOn()); });
        return sw;
    }
    void quit() {
        if (!closing) {
            closing = true;
            call(L"quit_app");
        }
    }
    void dispose() {
        if (tray.hWnd)
            Shell_NotifyIconW(NIM_DELETE, &tray);
        if (original)
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(original));
        timer.Stop();
        window.Close();
    }
};

static void deliver(std::string const &data) {
    if (!owner)
        return;
    try {
        owner->receive(Json::Parse(to_hstring(data)));
    } catch (hresult_error const &e) {
        owner->error(e.message());
    } catch (std::exception const &e) {
        owner->error(to_hstring(e.what()));
    }
}
static constexpr UINT trayMessage = WM_APP + 77;
static LRESULT CALLBACK message(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CLOSE) {
        if (owner->tray.hWnd) {
            ShowWindow(hwnd, SW_HIDE);
            owner->call(L"hidden");
        } else
            owner->quit();
        return 0;
    }
    if (msg == trayMessage) {
        if (lp == WM_LBUTTONUP) {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
        if (lp == WM_RBUTTONUP)
            owner->showTray();
        return 0;
    }
    if (msg == WM_GETMINMAXINFO) {
        const auto minSize = reinterpret_cast<MINMAXINFO *>(lp);
        const auto dpi = GetDpiForWindow(hwnd);
        minSize->ptMinTrackSize = {MulDiv(850, dpi, 96), MulDiv(640, dpi, 96)};
        return 0;
    }
    if ((msg == WM_EXITSIZEMOVE || msg == WM_DPICHANGED) && owner->ready)
        owner->observe();
    return CallWindowProcW(owner->original, hwnd, msg, wp, lp);
}
void Shell::observe() {
    RECT r{}, client{};
    if (!GetWindowRect(hwnd, &r) || !GetClientRect(hwnd, &client)) {
        error(L"无法读取窗口尺寸");
        return;
    }
    MONITORINFO monitor{sizeof(MONITORINFO)};
    if (!GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &monitor)) {
        error(L"无法读取显示器");
        return;
    }
    auto bounds = [](long x, long y, long w, long h) {
        Json v;
        v.Insert(L"x", Value::CreateNumberValue(x));
        v.Insert(L"y", Value::CreateNumberValue(y));
        v.Insert(L"width", Value::CreateNumberValue(w));
        v.Insert(L"height", Value::CreateNumberValue(h));
        return v;
    };
    RECT a = monitor.rcWork;
    Array screens;
    screens.Append(bounds(a.left, a.top, a.right - a.left, a.bottom - a.top));
    Json out;
    out.Insert(L"bounds", bounds(r.left, r.top, client.right, client.bottom));
    out.Insert(L"screens", screens);
    call(L"geometry", out);
}
void Shell::showTray() {
    HMENU menu = CreatePopupMenu();
    if (!menu) {
        error(L"菜单不可用");
        return;
    }
    UINT pos = 0;
    for (auto const &value : trayRows) {
        auto row = value.GetObject();
        auto title = text(row, L"title");
        if (row.HasKey(L"group"))
            title = text(row, L"group") + L" · " + title;
        AppendMenuW(menu,
                    MF_STRING | (flag(row, L"enabled") ? MF_ENABLED : MF_GRAYED) |
                        (flag(row, L"checked") ? MF_CHECKED : MF_UNCHECKED),
                    ++pos, title.c_str());
    }
    POINT point{};
    GetCursorPos(&point);
    SetForegroundWindow(hwnd);
    auto chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, point.x, point.y, 0, hwnd, nullptr);
    DestroyMenu(menu);
    if (chosen > 0 && static_cast<unsigned>(chosen) <= pos)
        call(L"menu", with(L"item", text(trayRows.GetAt(chosen - 1).GetObject(), L"id")));
}
void Shell::receive(Json const &packet) {
    if (packet.HasKey(L"id")) {
        auto id = static_cast<uint64_t>(packet.GetNamedNumber(L"id"));
        auto node = pending.extract(id);
        if (node.empty()) {
            error(L"无效的响应标识");
            return;
        }
        if (packet.HasKey(L"error")) {
            error(packet.GetNamedString(L"error"));
            closing = false;
            if (node.mapped().failed)
                node.mapped().failed();
            if (id == 1 || !ready) {
                window.Activate();
                ShowWindow(hwnd, SW_SHOW);
            }
            return;
        }
        if (node.mapped().complete)
            node.mapped().complete(packet.GetNamedValue(L"data"));
        return;
    }
    auto name = text(packet, L"event");
    auto data = object(packet, L"data");
    if (name == L"exit") {
        auto statusCode = packet.GetNamedNumber(L"data");
        dispose();
        Application::Current().Exit();
        if (statusCode != 0)
            ExitProcess(static_cast<UINT>(statusCode));
        return;
    }
    if (name == L"window") {
        auto op = text(packet, L"data");
        if (op == L"hide" || op == L"silent")
            ShowWindow(hwnd, SW_HIDE);
        if (op == L"refresh")
            refresh();
        if (op == L"show" || op == L"center") {
            window.Activate();
            ShowWindow(hwnd, SW_RESTORE);
        }
    } else if (name == L"restore") {
        RECT r{0, 0, static_cast<LONG>(data.GetNamedNumber(L"width")),
               static_cast<LONG>(data.GetNamedNumber(L"height"))};
        AdjustWindowRectExForDpi(&r, static_cast<DWORD>(GetWindowLongW(hwnd, GWL_STYLE)), FALSE,
                                 static_cast<DWORD>(GetWindowLongW(hwnd, GWL_EXSTYLE)),
                                 GetDpiForWindow(hwnd));
        SetWindowPos(hwnd, nullptr, static_cast<int>(data.GetNamedNumber(L"x")),
                     static_cast<int>(data.GetNamedNumber(L"y")), r.right - r.left, r.bottom - r.top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
    } else if (name == L"tray") {
        trayRows = array(packet, L"data");
        if (!tray.hWnd) {
            tray.cbSize = sizeof(tray);
            tray.hWnd = hwnd;
            tray.uID = 1;
            tray.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            tray.uCallbackMessage = trayMessage;
            tray.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
            wcscpy_s(tray.szTip, L"Clash for Windows");
            if (!Shell_NotifyIconW(NIM_ADD, &tray)) {
                tray.hWnd = nullptr;
                error(L"无法创建托盘图标");
            }
        }
    } else if (name == L"cfw://page") {
        const std::vector<wstring> names{L"general",     L"proxies", L"profiles", L"providers", L"logs",
                                         L"connections", L"rules",   L"settings", L"feedback"};
        auto it = std::find(names.begin(), names.end(), text(packet, L"data"));
        if (it != names.end())
            navigate(static_cast<unsigned>(it - names.begin()));
        else
            error(L"未知页面");
    } else if (name == L"cfw://update-available") {
        update = data;
        if (page == 8)
            render();
    } else if (name == L"cfw://shell-error") {
        error(text(data, L"message", L"桌面服务异常"));
    } else if (name == L"cfw://engine-event" || name == L"cfw://settings-changed" ||
               name == L"cfw://engine-snapshot") {
        if (data.HasKey(L"snapshot")) {
            clearStreams();
            invalidate();
        }
        if (data.HasKey(L"message")) {
            error(data.GetNamedString(L"message"));
            closing = false;
        } else if (ready)
            refresh();
    } else if (name == L"cfw://connections-snapshot" && !paused && stream.HasKey(L"stream_id") &&
               object(data, L"provenance").Stringify() == stream.Stringify()) {
        frame = object(data, L"payload");
        lastFrame = std::chrono::steady_clock::now();
        stat();
        if (page == 5 && !diagnostic)
            render();
    } else if (name == L"cfw://log-lines" && !pauseLogs && logStream.HasKey(L"stream_id") &&
               object(data, L"provenance").Stringify() == logStream.Stringify()) {
        for (auto const &item : array(data, L"payload")) {
            auto row = item.GetObject();
            logs.push_back(text(row, L"time") + L" · " + text(row, L"level") + L"  " +
                           text(row, L"message"));
        }
        logChanged = true;
        if (logs.size() > 1500)
            logs.erase(logs.begin(), logs.begin() + static_cast<ptrdiff_t>(logs.size() - 1500));
    } else if (name == L"cfw://stream-error") {
        auto source = object(data, L"provenance").Stringify();
        if (stream.HasKey(L"stream_id") && source == stream.Stringify()) {
            frame = Json{};
            stream = Json{};
            selection.clear();
        } else if (logStream.HasKey(L"stream_id") && source == logStream.Stringify()) {
            logStream = Json{};
        } else
            return;
        error(text(object(data, L"payload"), L"message"));
        render();
    }
}
void Shell::refresh() {
    if (!ready)
        return;
    if (refreshing) {
        repeatRefresh = true;
        return;
    }
    refreshing = true;
    warning.Visibility(Visibility::Collapsed);
    call(
        L"engine_snapshot", Json{},
        [this](IJsonValue const &result) {
            auto old = object(engine, L"snapshot");
            engine = result.GetObject();
            auto next = object(engine, L"snapshot");
            if (text(old, L"generation") != text(next, L"generation") ||
                text(old, L"config_digest") != text(next, L"config_digest")) {
                clearStreams();
                invalidate();
                controller = Json{};
                rules = Json{};
            }
            if (!text(engine, L"unavailable_reason").empty())
                error(text(engine, L"unavailable_reason"));
            auto state = object(object(engine, L"snapshot"), L"state");
            auto mode = text(state, L"state");
            connected = mode.ends_with(L"_active") && flag(object(state, L"runtime"), L"ready");
            proxy = connected && (mode == L"proxy_active" || mode == L"tunnel_system_proxy_active");
            tunnel = connected && (mode == L"tunnel_active" || mode == L"tunnel_system_proxy_active");
            if (connected) {
                if (!paused && !stream.HasKey(L"stream_id"))
                    read(L"start_connections_stream", stream);
                if (!pauseLogs && !logStream.HasKey(L"stream_id"))
                    read(L"start_log_stream", logStream);
                read(L"controller_snapshot", controller);
            } else {
                controller = Json{};
                clearStreams();
            }
            render();
            refreshing = false;
            if (std::exchange(repeatRefresh, false))
                refresh();
        },
        [this] {
            refreshing = false;
            engine = Json{};
            connected = tunnel = proxy = false;
            clearStreams();
            invalidate();
            render();
        });
    call(
        L"read_runtime_settings_snapshot", Json{},
        [this](auto const &v) {
            runtime = v.GetObject();
            render();
        },
        [this] {
            runtime = Json{};
            render();
        });
    call(L"read_settings_snapshot", Json{}, [this](IJsonValue const &value) {
        settings = value.GetObject();
        auto themeValue = text(object(settings, L"settings"), L"theme");
        root.RequestedTheme(themeValue == L"dark"    ? ElementTheme::Dark
                            : themeValue == L"light" ? ElementTheme::Light
                                                     : ElementTheme::Default);
        render();
    });
    call(L"profiles_snapshot", Json{}, [this](IJsonValue const &value) {
        profiles = value.GetObject();
        loadPage();
        render();
    });
}
void Shell::loadPage() {
    if (!ready)
        return;
    if (page == 6 && connected)
        read(L"rules_snapshot", rules);
    if (!connected && text(object(object(engine, L"snapshot"), L"state"), L"state") == L"off" &&
        (page == 1 || page == 6 || page == 0)) {
        for (auto const &item : array(profiles, L"profiles"))
            if (flag(item.GetObject(), L"active")) {
                savedGroups(text(item.GetObject(), L"id"));
                break;
            }
    }
    if (page == 3) {
        for (auto const &item : array(profiles, L"profiles"))
            if (flag(item.GetObject(), L"active")) {
                read(L"providers_snapshot", providers,
                     with(L"expected_profile_id", text(item.GetObject(), L"id")));
                break;
            }
    }
}
void Shell::theme() {
    dark = root.ActualTheme() == ElementTheme::Dark;
    root.Background(Brush(dark ? rgb(0x102440, 245) : rgb(0xeaf3ff, 245)));
    render();
}
static DWORD restorePage();
void Shell::launch() {
    auto saved = restorePage();
    page = saved & 15;
    generalSettings = (saved & 16) != 0;
    diagnostic = (saved & 32) != 0;
    window.Title(L"Clash for Windows");
    check_hresult(window.as<IWindowNative>()->get_WindowHandle(&hwnd));
    original = reinterpret_cast<WNDPROC>(
        SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(message)));
    if (!original)
        throw_last_error();
    auto dpi = GetDpiForWindow(hwnd);
    window.AppWindow().ResizeClient({MulDiv(1100, dpi, 96), MulDiv(760, dpi, 96)});
    root.Padding(Thickness{14, 12, 14, 14});
    body.Spacing(14);
    auto main = stack(10);
    warning = label(L"", 13);
    warning.TextWrapping(TextWrapping::Wrap);
    warning.Visibility(Visibility::Collapsed);
    warning.Foreground(Brush(rgb(0xd07828)));
    add(main, warning);
    add(main, body);
    scroll.Content(main);
    scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
    scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
    auto container = columns(panel(nav, 10), panel(scroll, 16), 196, true);
    root.Children().Append(container);
    root.SizeChanged([this](auto &&, SizeChangedEventArgs const &change) {
        if ((change.PreviousSize().Width < 1000) != (change.NewSize().Width < 1000))
            render();
    });
    root.ActualThemeChanged([this](auto &&, auto &&) { theme(); });
    window.Content(root);
    theme();
    timer.Interval(1s);
    timer.Tick([this](auto &&, auto &&) {
        if (!IsWindowVisible(hwnd) || IsIconic(hwnd))
            return;
        if (logChanged && page == 4) {
            logChanged = false;
            render();
        } else
            stat();
        if (revision && !readingRevision && !checking) {
            readingRevision = true;
            call(
                L"connection_network_revision", Json{},
                [this](IJsonValue const &v) {
                    readingRevision = false;
                    if (revision && *revision != v.GetNumber()) {
                        invalidate();
                        render();
                    }
                },
                [this] {
                    readingRevision = false;
                    invalidate();
                    render();
                });
        }
    });
    timer.Start();
    if (!cfw_start(notify, schedule)) {
        error(L"Rust 启动失败");
        window.Activate();
        return;
    }
    observe();
    call(L"boot_payload", Json{}, [this](auto const &) {
        ready = true;
        refresh();
        call(L"report_dashboard_startup", with(L"code", L"ready"));
    });
}
void Shell::stat() {
    auto now = std::chrono::steady_clock::now();
    if (now - lastFrame > 3s && frame.HasKey(L"connections") && !paused) {
        frame = Json{};
        selection.clear();
        if (page == 5 && !diagnostic) {
            render();
            return;
        }
    }
    auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now - started).count();
    auto metrics = object(frame, L"rate");
    clock.Text(
        std::format(L"运行时间   {:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60));
    up.Text(L"↑  " + rate(metrics, L"up"));
    down.Text(L"↓  " + rate(metrics, L"down"));
    if (readDown) {
        readDown.Text(L"↓ " + rate(metrics, L"down"));
        readUp.Text(L"↑ " + rate(metrics, L"up"));
        count.Text(L"实时连接   " + text(frame, L"count", L"—"));
        plot();
    }
}
void Shell::render() {
    body.Children().Clear();
    nav.Children().Clear();
    readDown = nullptr;
    chart = nullptr;
    auto speeds = stack(6);
    speeds.Margin(Thickness{24, 12, 0, 16});
    up = label(L"", 15);
    down = label(L"", 15);
    add(speeds, up);
    add(speeds, down);
    add(nav, speeds);
    nav.Spacing(10);
    for (unsigned i = 0; i < titles.size(); i++) {
        auto b = button(L"", [this, i] { navigate(i); }, page == i);
        auto row = stack(14, true);
        auto icon = label(symbols[i], 17);
        icon.FontFamily(Media::FontFamily(L"Segoe Fluent Icons"));
        auto name = label(titles[i], 15, true);
        if (page == i) {
            name.Foreground(Brush(rgb(0xffffff)));
            icon.Foreground(Brush(rgb(0xffffff)));
        }
        add(row, icon);
        add(row, name);
        b.Content(row);
        b.Height(44);
        b.HorizontalAlignment(HorizontalAlignment::Stretch);
        b.HorizontalContentAlignment(HorizontalAlignment::Left);
        b.Padding(Thickness{16, 0, 8, 0});
        if (page != i)
            b.Background(Brush(rgb(0, 0)));
        Automation::AutomationProperties::SetName(b, titles[i]);
        add(nav, b);
    }
    clock = label(L"", 12, false, true);
    clock.Margin(Thickness{10, 16, 0, 0});
    add(nav, clock);
    auto tag = text(object(object(engine, L"snapshot"), L"state"), L"state");
    auto phase = connected          ? (tag == L"local_proxy_active" ? L"本地代理" : L"已连接")
                 : tag == L"off"    ? L"未连接"
                 : tag == L"failed" ? L"连接失败"
                 : tag.empty()      ? L"不可用"
                                    : L"正在切换";
    status = label(wstring(L"●  ") + phase, 14, true);
    status.Margin(Thickness{10, 6, 0, 0});
    add(nav, status);
    auto head = stack(8, true);
    auto title = label(page == 0 ? L"Clash for Windows" : titles[page], 25, true);
    add(head, title);
    if (page == 0 || page == 5) {
        bool choice = page == 0 ? generalSettings : !diagnostic;
        add(head, button(
                      page == 0 ? L"常规设置" : L"实时连接",
                      [this] {
                          generalSettings = page == 0 || generalSettings;
                          if (page == 5)
                              diagnostic = false;
                          navigate(page);
                      },
                      choice));
        add(head, button(
                      page == 0 ? L"运行概览" : L"连接诊断",
                      [this] {
                          if (page == 0)
                              generalSettings = false;
                          else
                              diagnostic = true;
                          navigate(page);
                      },
                      !choice));
    }
    auto reload = button(L"重新加载", [this] { refresh(); });
    reload.IsEnabled(ready);
    add(body, columns(head, reload, 88));
    if (page == 0) {
        if (generalSettings)
            general();
        else
            overview();
    } else if (page == 5) {
        if (diagnostic)
            diagnostics();
        else
            connections();
    } else
        workspace();
    stat();
}
#include "pages.inl"
#include "tools.inl"

struct App : ApplicationT<App> {
    std::unique_ptr<Shell> shell;
    void OnLaunched(LaunchActivatedEventArgs const &) {
        queue = DispatcherQueue::GetForCurrentThread();
        shell = std::make_unique<Shell>();
        owner = shell.get();
        shell->launch();
    }
    ~App() {
        owner = nullptr;
    }
};
} // namespace desktop
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    using namespace winrt;
    try {
        init_apartment(apartment_type::single_threaded);
        check_hresult(MddBootstrapInitialize(0x00010008, nullptr, PACKAGE_VERSION{}));
        winrt::Microsoft::UI::Xaml::Application::Start([](auto &&) { make<desktop::App>(); });
        MddBootstrapShutdown();
        return 0;
    } catch (hresult_error const &error) {
        MessageBoxW(nullptr, error.message().c_str(), L"Clash for Windows", MB_OK | MB_ICONERROR);
        return 1;
    }
}
