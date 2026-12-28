#include "platform.h"
#include "interaction_state.h"

#include <shcore.h>
#include <shlwapi.h>

#include <winrt/Windows.UI.ViewManagement.h>
#include <winrt/Windows.ApplicationModel.DataTransfer.h>
#include <memory>
#include <optional>
#include <bit>
#include <set>
#include <algorithm>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.XamlTypeInfo.h>
#include <winrt/Windows.UI.Xaml.Interop.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Microsoft.UI.Xaml.Media.Imaging.h>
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
#include <DesktopStrings.inc>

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
// Command replies pass through serde_json::Value. Events serialize the
// StreamBinding struct directly, so member order can differ at every level.
// Compare the entire binding, including runtime, generation and stream id.
static bool sameStream(Json const &left, Json const &right) {
    if (!left.HasKey(L"stream_id") || !right.HasKey(L"stream_id") || left.Size() != 3 ||
        right.Size() != 3)
        return false;
    if (left.GetNamedString(L"stream") != right.GetNamedString(L"stream") ||
        left.GetNamedNumber(L"stream_id") != right.GetNamedNumber(L"stream_id"))
        return false;
    auto a = left.GetNamedObject(L"runtime"), b = right.GetNamedObject(L"runtime");
    if (a.Size() != 4 || b.Size() != 4 ||
        a.GetNamedBoolean(L"ready") != b.GetNamedBoolean(L"ready") ||
        a.GetNamedString(L"owner") != b.GetNamedString(L"owner") ||
        a.GetNamedString(L"config_digest") != b.GetNamedString(L"config_digest"))
        return false;
    auto x = a.GetNamedObject(L"context"), y = b.GetNamedObject(L"context");
    return x.Size() == 3 && y.Size() == 3 &&
           x.GetNamedNumber(L"generation") == y.GetNamedNumber(L"generation") &&
           x.GetNamedNumber(L"config_epoch") == y.GetNamedNumber(L"config_epoch") &&
           x.GetNamedString(L"installation_id") == y.GetNamedString(L"installation_id");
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
static Media::LinearGradientBrush blend(Color a, Color b) {
    Media::LinearGradientBrush brush;
    brush.StartPoint({0, 0});
    brush.EndPoint({1, 1});
    for (auto [offset, color] : {std::pair{0., a}, std::pair{1., b}}) {
        Media::GradientStop stop;
        stop.Offset(offset);
        stop.Color(color);
        brush.GradientStops().Append(stop);
    }
    return brush;
}
static wstring quantity(double bytes) {
    if (bytes >= 1073741824)
        return std::format(L"{:.2f} GiB", bytes / 1073741824);
    if (bytes >= 1048576)
        return std::format(L"{:.2f} MiB", bytes / 1048576);
    if (bytes >= 1024)
        return std::format(L"{:.2f} KiB", bytes / 1024);
    return std::format(L"{:.0f} B", bytes);
}
static wstring rate(Json const &row, hstring const &key) {
    auto v = field(row, key);
    if (v.ValueType() != Kind::Number)
        return L"—";
    return quantity(v.GetNumber()) + L"/s";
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
    Border rail{nullptr}, workspaceFrame{nullptr};
    TextBlock totals{nullptr};
    Json subscriptions{};
    size_t firstRow{};
    static constexpr size_t batchSize = 48;
    void paginate(size_t total, StackPanel const &target);
    void paginate(size_t total) { paginate(total, body); }
    wstring proxyGroup, savedDigest, latencyProfile;
    std::vector<wstring> latencyNames;
    std::map<wstring, wstring> latencies;
    std::chrono::steady_clock::time_point latencyLimit;
    bool hideTimeouts{}, showNodes{true}, testingLatency{}, stopLatency{};
    bool showProcess{true}, breakOnProxyChange{true};
    std::map<wstring, bool> groupTimeouts;
    unsigned latencyGeneration{};
    wstring activeProfile() const;
    uint32_t groupIndex(Array const &groups) const;
    void proxyPage(wstring const &profile);
    void providerBatch(wstring const &command, wstring const &profile);
    void testLatency(Array const &options);
    void latencyBatch();
    void stopTesting();
    void subscriptionInterval(StackPanel const &items);
    void editRuntime(hstring const &key);
    void networkForm();
    void automationForm(Json const &snapshot);
    void saveRuntime(Json const &source, Json const &next);
    double chartWidth = -1;
    std::chrono::steady_clock::time_point lastPlot{};

    DispatcherTimer timer{};
    HWND hwnd{};
    WNDPROC original{};
    NOTIFYICONDATAW tray{};
    UINT taskbarCreated{};
    Json engine{}, runtime{}, settings{}, profiles{}, controller{}, providers{}, rules{}, report{},
        stream{}, logStream{}, frame{};
    Array trayRows{};
    Json update{}, probeResult{}, udpResult{};
    std::optional<double> revision;
    unsigned networkGeneration{};
    RequestGeneration controllerReads, profileReads, editorReads, updateReviews, preparations;
    ProviderView providerView;
    void clearProviders() {
        providerView.clear();
        providers = Json{};
    }
    void readProviders();
    void readController();
    unsigned streamGeneration{};
    bool startingConnections{}, startingLogs{};
    void startStream(bool logsRequested);
    bool pauseLogs{}, logChanged{}, refreshing{}, repeatRefresh{}, editing{}, readingRevision{};
    bool canSwitch() const {
        auto mode = text(object(object(engine, L"snapshot"), L"state"), L"state");
        return ready && !editing && (connected || mode == L"off");
    }
    void invalidate() {
        ++networkGeneration;
        stopLatency = true;
        stale = report.HasKey(L"services");
        reveal = false;
        probeResult = Json{};
        udpResult = Json{};
        revision.reset();
    }
    bool canToggle(bool tun) const {
        if (!canSwitch())
            return false;
        if (tun ? tunnel : proxy)
            return true;
        auto caps = object(engine, L"capabilities");
        return flag(caps, tun ? L"tunnel" : L"system_proxy") &&
               (!(tun ? proxy : tunnel) || flag(caps, L"tunnel_system_proxy"));
    }
    void shortcuts();
    void checkedProbe(wstring const &command, Json const &args);
    void showProbe();
    void profileActions(StackPanel const &rows, Json const &p);
    void editProfile(Json const &args, wstring section);
    bool savingSheet{};
    void credentials(wstring const &id, Json const &form);
    void updateControls(StackPanel const &row);
    void reviewUpdates(bool check);
    void credentialCleanup();
    void migrateSubscription();
    bool updateReviewed{};
    wstring updateNotice, stagedVersion, preparingVersion, updateProgress;
    TextBlock progressLabel{nullptr};
    bool cancellingUpdate{}, committingUpdate{}, openingRelease{}, reviewingUpdate{}, reviewFailed{};
    wstring cancelError;
    void progress(Json const &data);
    void cancelUpdate();
    void commitUpdate(Json const &args);
    static fire_and_forget dropFiles(Shell *requestor, DragEventArgs args);
    void importFiles(std::vector<wstring> paths);
    void settingsRepair();
    void confirmRepair(wstring const &file, wstring const &reason);
    static fire_and_forget showCode(Shell *requestor, hstring svg);
    void savedGroups(wstring const &id);
    void clearStreams() {
        // Profile and diagnostics reads also invalidate network observations.
        // Only a stream reset should discard starts for this engine.
        ++streamGeneration;
        controllerReads.invalidate();
        stream = Json{};
        logStream = Json{};
        frame = Json{};
        startingConnections = startingLogs = false;
        chartWidth = -1;
        selection.clear();
    }
    struct LogLine {
        wstring level, display;
    };
    std::vector<LogLine> logs;
    wstring logLevel{L"all"};
    std::unique_ptr<CfwSearch, decltype(&cfw_search_free)> expression{nullptr, &cfw_search_free};
    void setSearch(wstring value) {
        query = std::move(value);
        firstRow = 0;
        expression.reset();
        if (query.empty() || page < 4 || page > 6)
            return;
        auto bytes = to_string(hstring(query));
        expression.reset(cfw_search_compile(reinterpret_cast<uint8_t const *>(bytes.data()), bytes.size()));
    }
    bool matches(wstring const &line) const {
        if (query.empty())
            return true;
        if (!expression)
            return FindStringOrdinal(FIND_FROMSTART, line.c_str(), -1, query.c_str(), -1, TRUE) >= 0;
        auto bytes = to_string(hstring(line));
        return cfw_search_matches(expression.get(), reinterpret_cast<uint8_t const *>(bytes.data()),
                                  bytes.size());
    }
    enum class Order { Start, Host, Uploaded, Downloaded, Speed, Up, Down };
    Order connectionOrder{Order::Start};
    bool descending{};
    void connectionSortControls();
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
    wstring query, selection, selectionStart, checkId;
    size_t localeIndex{};
    // Dashboard refresh independently reads the controller, both streams,
    // profiles, preferences and the engine. Only rebuild General's controls
    // when something they display or capture has changed. Retain focus and
    // UI Automation identities through unrelated replies.
    struct GeneralState {
        size_t language;
        bool dark, ready, editing, savingPreferences, connected, proxy, tunnel, recover;
        double width, height;
        hstring state, desired, capabilities, runtime, preferences;
        bool operator==(GeneralState const &) const = default;
    };
    std::optional<GeneralState> lastGeneral;
    struct ConnectionToolbar {
        size_t language;
        bool dark, ready, paused, descending, compact, processes;
        Order order;
        wstring search, font, phase;
        bool operator==(ConnectionToolbar const &) const = default;
    };
    std::optional<ConnectionToolbar> lastToolbar;
    Json toolbarBinding{};
    // A missing translation must fail the build, including labels split
    // across multiple literal tokens. No catalog search runs on the UI thread.
    struct MessageKey {
        size_t index;
        consteval MessageKey(const wchar_t *text) : index(0) {
            std::wstring_view key(text);
            size_t end = std::size(translations);
            while (index < end) {
                auto mid = index + (end - index) / 2;
                if (translations[mid].key < key)
                    index = mid + 1;
                else
                    end = mid;
            }
            if (index == std::size(translations) || translations[index].key != key)
                throw "Missing translation in DesktopStrings.inc";
        }
    };
    const wchar_t *tr(MessageKey key) const {
        return translations[key.index].values[localeIndex];
    }
    void setLanguage(wstring const &language) {
        if (language == L"zh-Hans")
            localeIndex = 1;
        else if (language == L"zh-Hant")
            localeIndex = 2;
        else if (language == L"ja")
            localeIndex = 3;
        else if (language == L"en")
            localeIndex = 0;
        else
            throw hresult_invalid_argument(L"Unsupported language");
    }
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
    void styleButton(Button const &b, bool primary) const {
        b.Background(Brush(dark ? rgb(0x304a6a, 165) : rgb(0xe7f1ff, 205)));
        b.BorderBrush(Brush(dark ? rgb(0x456990, 155) : rgb(0xbbd3f4, 160)));
        b.Foreground(Brush(ink()));
        if (primary) {
            b.Background(blend(rgb(dark ? 0x336daa : 0x408bfa), rgb(dark ? 0x173c62 : 0x1060d5)));
            b.Foreground(Brush(rgb(0xffffff)));
        }
    }
    Button button(wstring const &title, Action action, bool primary = false) {
        Button b;
        b.Content(box_value(hstring(title)));
        b.CornerRadius(CornerRadius{16, 16, 16, 16});
        b.VerticalAlignment(VerticalAlignment::Center);
        styleButton(b, primary);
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
    Button choiceButton(wstring const &title, Action action, bool selected) {
        auto option = button(title, std::move(action), selected);
        if (selected)
            Automation::AutomationProperties::SetItemStatus(option, tr(L"Selected"));
        return option;
    }
    void error(std::wstring_view msg) {
        if (msg.starts_with(L"Windows runtime executable:")) {
            warning.Text(tr(L"Windows runtime unavailable"));
            ToolTipService::SetToolTip(warning, box_value(hstring(msg)));
        } else {
            ToolTipService::SetToolTip(warning, nullptr);
            warning.Text(msg);
        }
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
            error(wstring(tr(L"Request not accepted")) + L"   " + name);
            if (entry.mapped().failed)
                entry.mapped().failed();
        }
    }
    void mutate(wstring const &name, Json const &args = Json{}) {
        if (!ready || editing) {
            error(tr(L"Service busy or unavailable"));
            render();
            return;
        }
        const bool routing = name == L"select_proxy" || name == L"set_proxy_mode";
        Json expected{nullptr};
        if (routing && breakOnProxyChange && !paused && stream.HasKey(L"stream_id") &&
            array(frame, L"connections").Size())
            expected = stream;
        editing = true;
        if (routing)
            render();
        call(
            name, args,
            [this, expected, routing](IJsonValue const &reply) {
                bool changed = false;
                wstring saveError;
                if (routing) {
                    if (reply.ValueType() != Kind::Object ||
                        field(reply.GetObject(), L"live_changed").ValueType() != Kind::Boolean) {
                        editing = false;
                        refresh();
                        error(tr(L"Invalid service response"));
                        return;
                    }
                    auto receipt = reply.GetObject();
                    changed = receipt.GetNamedBoolean(L"live_changed");
                    saveError = text(receipt, L"save_error");
                }
                auto finish = [this, saveError](wstring cleanupError) {
                    editing = false;
                    refresh();
                    if (!saveError.empty() || !cleanupError.empty())
                        error(saveError + (!saveError.empty() && !cleanupError.empty() ? L"\n" : L"") +
                              cleanupError);
                };
                if (shouldDisconnect(changed, breakOnProxyChange, paused,
                                     expected && sameStream(expected, stream),
                                     array(frame, L"connections").Size() != 0)) {
                    Json cleanup;
                    cleanup.Insert(L"expected", expected);
                    auto cutoff = field(reply.GetObject(), L"close_before_ns");
                    if (cutoff.ValueType() != Kind::String) {
                        finish(tr(L"Invalid service response"));
                        return;
                    }
                    cleanup.Insert(L"before_ns", cutoff);
                    call(L"close_previous_connections", cleanup, [finish](auto const &) { finish({}); },
                         [this, finish] { finish(wstring(warning.Text())); });
                } else {
                    finish({});
                }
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
    void applyPreferences(Json const &snapshot);
    void changePreference(hstring const &key, IJsonValue const &value);
    void savePreferences(wstring const &command, Json const &args, hstring const &key = {},
                         IJsonValue const &expected = nullptr);
    uint64_t preferencesRevision{};
    bool savingPreferences{};
    void navigate(unsigned target);
    void refresh();
    void render();
    struct ServiceIcon {
        const wchar_t *name;
        WORD resource;
        Media::Imaging::BitmapImage source{nullptr};
    };
    ServiceIcon serviceIcons[4]{
        {L"Claude", 101}, {L"ChatGPT", 102}, {L"Anthropic", 103}, {L"Cloudflare", 104}};
    FrameworkElement serviceTitle(wstring const &name);
    void overview();
    void general();
    void connections();
    void updateConnectionRows();
    struct ConnectionItem {
        wstring id, start, caption;
        Json data{nullptr};
        Button control{nullptr};
        bool selected{};
    };
    struct ConnectionRows {
        StackPanel list{}, pager{}, detail{};
        Grid layout{nullptr};
        TextBlock partial{nullptr}, empty{nullptr};
        std::optional<std::pair<size_t, size_t>> pagination;
        std::vector<std::shared_ptr<ConnectionItem>> items;
        std::weak_ptr<ConnectionItem> inspected;
        wstring process, host, rule;
        hstring chains;
        TextBlock rateLabel{nullptr}, uploaded{nullptr}, downloaded{nullptr};
        Canvas graph{nullptr};
    };
    std::optional<ConnectionRows> liveRows;
    void updateConnectionDetail(std::shared_ptr<ConnectionItem> const &item,
                                wstring const &name, wstring const &host);
    TextBlock liveCount{nullptr};
    void diagnostics();
    void workspace();
    void plot();
    void observe();
    void registerTray();
    void showTray();
    void present(wstring const &title, UIElement const &content, wstring const &primary = {},
                 Action submit = {}, Action cancel = {},
                 std::function<void(TextBlock const &)> submitAsync = {});
    void dismissSheet();
    Action sheetCancel;
    bool profilesReady{};
    void loadRoutePage();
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
        Automation::AutomationProperties::SetName(sw, title);
        sw.IsOn(value);
        sw.IsEnabled(allowed);
        sw.OnContent(box_value(hstring(title)));
        sw.OffContent(box_value(hstring(title)));
        if (action)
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
    void dispose(UINT statusCode = 0) {
        if (tray.hWnd)
            Shell_NotifyIconW(NIM_DELETE, &tray);
        if (original)
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(original));
        timer.Stop();
        // The coordinator has finished restoring OS state. Closing the last
        // XAML window can terminate with status zero before control returns.
        if (statusCode != 0)
            ExitProcess(statusCode);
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
    // Explorer broadcasts this message when its notification area returns.
    if (owner->taskbarCreated && msg == owner->taskbarCreated && owner->trayRows.Size()) {
        owner->registerTray();
        return 0;
    }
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
        error(tr(L"Window bounds unavailable"));
        return;
    }
    MONITORINFO monitor{};
    monitor.cbSize = sizeof(monitor);
    if (!GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &monitor)) {
        error(tr(L"Displays unavailable"));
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
void Shell::registerTray() {
    const bool registered = tray.hWnd != nullptr;
    if (registered && Shell_NotifyIconW(NIM_MODIFY, &tray))
        return;
    tray.cbSize = sizeof(tray);
    tray.hWnd = hwnd;
    tray.uID = 1;
    tray.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    tray.uCallbackMessage = trayMessage;
    tray.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
    wcscpy_s(tray.szTip, L"Clash for Windows");
    if (!Shell_NotifyIconW(NIM_ADD, &tray)) {
        tray.hWnd = nullptr;
        error(tr(L"Cannot create tray icon"));
        if (!IsWindowVisible(hwnd))
            ShowWindow(hwnd, SW_SHOW);
    }
    // About can already be visible when startup finishes or Explorer restarts.
    if (page == 8 && registered != (tray.hWnd != nullptr))
        render();
}

void Shell::showTray() {
    HMENU menu = CreatePopupMenu();
    if (!menu) {
        error(tr(L"Menu unavailable"));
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
            error(tr(L"Invalid response ID"));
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
        dispose(static_cast<UINT>(statusCode));
        Application::Current().Exit();
        return;
    }
    if (name == L"window") {
        auto op = text(packet, L"data");
        if (op == L"hide" || op == L"silent") {
            // Never leave a background-only dashboard with no way back in.
            if (tray.hWnd)
                ShowWindow(hwnd, SW_HIDE);
            else {
                ShowWindow(hwnd, SW_SHOW);
                error(tr(L"Cannot create tray icon"));
            }
        }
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
        if (!tray.hWnd)
            registerTray();
    } else if (name == L"cfw://page") {
        const std::vector<wstring> names{L"general",     L"proxies", L"profiles", L"providers", L"logs",
                                         L"connections", L"rules",   L"settings", L"feedback"};
        auto it = std::find(names.begin(), names.end(), text(packet, L"data"));
        if (it != names.end())
            navigate(static_cast<unsigned>(it - names.begin()));
        else
            error(tr(L"Unknown page"));
    } else if (name == L"cfw://routing-mode-changed") {
        invalidate();
        refresh();
        render();
    } else if (name == L"cfw://update-progress") {
        progress(data);
    } else if (name == L"cfw://update-available") {
        update = data;
        if (page == 8)
            render();
    } else if (name == L"cfw://shell-error") {
        error(text(data, L"message", tr(L"Desktop service error")));
    } else if (name == L"cfw://subscription-updates" || name == L"cfw://profiles-changed" ||
               name == L"cfw://proxy-selected") {
        stopLatency = true;
        if (ready)
            refresh();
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
               sameStream(object(data, L"provenance"), stream)) {
        frame = object(data, L"payload");
        lastFrame = std::chrono::steady_clock::now();
        if (IsWindowVisible(hwnd) && !IsIconic(hwnd)) {
            if (page == 5 && !diagnostic && liveRows)
                updateConnectionRows();
            stat();
        }
    } else if (name == L"cfw://log-lines" && !pauseLogs && logStream.HasKey(L"stream_id") &&
               sameStream(object(data, L"provenance"), logStream)) {
        for (auto const &item : array(data, L"payload")) {
            auto row = item.GetObject();
            auto level = text(row, L"level");
            auto line = text(row, L"time") + L" · " + level + L" · " + text(row, L"source") +
                        L"  " + text(row, L"message");
            for (auto const &extra : array(row, L"fields")) {
                auto detail = extra.GetObject();
                line += L" · " + text(detail, L"key") + L"=" + text(detail, L"value");
            }
            logs.push_back({std::move(level), std::move(line)});
        }
        logChanged = true;
        if (logs.size() > 1500)
            logs.erase(logs.begin(), logs.begin() + static_cast<ptrdiff_t>(logs.size() - 1500));
    } else if (name == L"cfw://stream-error") {
        auto source = object(data, L"provenance");
        if (sameStream(source, stream)) {
            frame = Json{};
            stream = Json{};
            selection.clear();
        } else if (sameStream(source, logStream)) {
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
    profilesReady = false;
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
                latencies.clear();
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
                startStream(false);
                startStream(true);
                readController();
            } else {
                controller = Json{};
                clearStreams();
            }
            refreshing = false;
            if (profilesReady)
                loadRoutePage();
            render();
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
    // A slow observation of a previous revision must not repaint a newer
    // user choice. The login registration is queried on its own page.
    if (!savingPreferences) {
        auto revisionAtRead = ++preferencesRevision;
        Json options;
        options.Insert(L"include_login_item_status",
                       Value::CreateBooleanValue(page == 0 && generalSettings));
        call(L"read_settings_snapshot", options, [this, revisionAtRead](IJsonValue const &value) {
            if (revisionAtRead == preferencesRevision)
                applyPreferences(value.GetObject());
        });
    }
    auto profileRead = profileReads.begin();
    // Providers are loaded from the selected document, independently of the
    // engine snapshot. Block existing actions until selection is confirmed.
    if (page == 3 && !providerView.profile.empty())
        providerView.awaitSelection();
    call(
        L"profiles_snapshot", Json{},
        [this, profileRead](IJsonValue const &value) {
            if (!profileReads.accepts(profileRead))
                return;
            auto previousProfile = activeProfile();
            profiles = value.GetObject();
            profilesReady = true;
            if (activeProfile() != previousProfile) {
                clearProviders();
                invalidate();
                latencies.clear();
                proxyGroup.clear();
                groupTimeouts.clear();
                savedDigest.clear();
                if (!connected)
                    controller = Json{};
                else if (!refreshing)
                    readController();
            }
            loadPage();
            render();
        },
        [this, profileRead] {
            if (profileReads.accepts(profileRead) && page == 3) {
                providerView.awaitSelection();
                providerView.rejected();
                render();
            }
        });
}
void Shell::loadPage() {
    if (!ready)
        return;
    if (page == 3)
        readProviders();
    if (!refreshing && profilesReady)
        loadRoutePage();
}
void Shell::loadRoutePage() {
    // Either snapshot may arrive first. An offline group read started before
    // the engine reply could be invalidated when it clears the live streams.
    if (page == 2)
        read(L"subscription_updates", subscriptions);
    if (page == 6 && connected)
        read(L"rules_snapshot", rules);
    if (!connected && text(object(object(engine, L"snapshot"), L"state"), L"state") == L"off" &&
        (page == 1 || page == 6 || page == 0)) {
        auto id = activeProfile();
        if (!id.empty())
            savedGroups(id);
    }
}
void Shell::startStream(bool logsRequested) {
    auto &pendingStart = logsRequested ? startingLogs : startingConnections;
    auto const &binding = logsRequested ? logStream : stream;
    if (pendingStart || !connected || (logsRequested ? pauseLogs : paused) || binding.HasKey(L"stream_id"))
        return;
    pendingStart = true;
    auto generation = streamGeneration;
    auto finished = [this, logsRequested, generation](Json const &result) {
        if (generation != streamGeneration)
            return;
        (logsRequested ? startingLogs : startingConnections) = false;
        if (connected && !(logsRequested ? pauseLogs : paused))
            (logsRequested ? logStream : stream) = result;
        render();
    };
    call(logsRequested ? L"start_log_stream" : L"start_connections_stream", Json{},
         [finished](IJsonValue const &value) { finished(value.GetObject()); },
         [finished] { finished(Json{}); });
}
void Shell::readController() {
    auto request = controllerReads.begin();
    call(L"controller_snapshot", Json{},
         [this, request](IJsonValue const &value) {
             if (connected && controllerReads.accepts(request)) {
                 controller = value.GetObject();
                 render();
             }
         },
         [this, request] {
             if (controllerReads.accepts(request)) {
                 controller = Json{};
                 render();
             }
         });
}
void Shell::readProviders() {
    auto id = activeProfile();
    if (providerView.profile != id)
        clearProviders();
    if (id.empty())
        return;
    auto request = providerView.begin(id);
    call(L"providers_snapshot", with(L"expected_profile_id", id),
         [this, request](IJsonValue const &value) {
             if (!providerView.accepts(request, activeProfile()))
                 return;
             auto snapshot = value.GetObject();
             auto binding = object(snapshot, L"selection");
             if (text(binding, L"profile_id") != providerView.profile || text(binding, L"revision").empty() ||
                 field(snapshot, L"proxy_providers").ValueType() != Kind::Array ||
                 field(snapshot, L"rule_providers").ValueType() != Kind::Array) {
                 providerView.rejected();
                 error(tr(L"Invalid service response"));
                 render();
                 return;
             }
             SYSTEMTIME time{};
             GetLocalTime(&time);
             providers = snapshot;
             providerView.loaded(request, std::format(L"{:02}:{:02}:{:02}", time.wHour, time.wMinute,
                                                       time.wSecond));
             if (page == 3)
                 render();
         },
         [this, request] {
             if (providerView.accepts(request, activeProfile())) {
                 providerView.rejected();
                 if (page == 3)
                     render();
             }
         });
}
void Shell::applyPreferences(Json const &snapshot) {
    auto saved = snapshot.GetNamedObject(L"settings");
    auto selected = saved.GetNamedString(L"theme");
    if (selected != L"dark" && selected != L"light" && selected != L"system")
        throw hresult_invalid_argument(tr(L"Invalid service response"));
    setLanguage(text(snapshot, L"resolved_locale"));
    settings = snapshot;
    auto requested = selected == L"dark"    ? ElementTheme::Dark
                     : selected == L"light" ? ElementTheme::Light
                                            : ElementTheme::Default;
    if (root.RequestedTheme() != requested)
        root.RequestedTheme(requested);
    // Programmatic brushes are not ThemeResource bindings. Apply the full
    // confirmed palette even when WinUI delivers no ActualThemeChanged event.
    theme();
    if (!std::exchange(updateReviewed, true))
        reviewUpdates(saved.GetNamedBoolean(L"check_for_updates"));
}
void Shell::changePreference(hstring const &key, IJsonValue const &value) {
    if (!settings.HasKey(L"settings")) {
        error(tr(L"Service busy or unavailable"));
        return;
    }
    // The startup flag is transactional. Never send a changed startup
    // intent as part of an ordinary appearance or language update.
    if (key == L"launch_at_login") {
        savePreferences(L"set_launch_at_login_enabled", enabled(value.GetBoolean()), key, value);
        return;
    }
    auto next = Json::Parse(settings.GetNamedObject(L"settings").Stringify());
    next.Insert(key, value);
    Json args;
    args.Insert(L"settings", next);
    savePreferences(L"write_settings_snapshot", args, key, value);
}

void Shell::savePreferences(wstring const &command, Json const &args, hstring const &key,
                            IJsonValue const &expected) {
    if (!ready || editing || savingPreferences) {
        error(tr(L"Service busy or unavailable"));
        return;
    }
    // Invalidate pending reads before dispatch. Publish the acknowledged
    // snapshot directly, without an intervening editable stale snapshot.
    savingPreferences = true;
    ++preferencesRevision;
    render();
    call(
        command, args,
        [this, key, expected](auto const &reply) {
            savingPreferences = false;
            auto confirmed = reply.GetObject();
            auto current = confirmed.GetNamedObject(L"settings");
            if (!confirmed.GetNamedBoolean(L"persisted") ||
                (expected && current.GetNamedValue(key).Stringify() != expected.Stringify())) {
                render();
                throw hresult_invalid_argument(tr(L"Invalid service response"));
            }
            applyPreferences(confirmed);
        },
        [this] {
            savingPreferences = false;
            render();
        });
}
void Shell::theme() {
    auto requested = root.RequestedTheme();
    dark = (requested == ElementTheme::Default ? root.ActualTheme() : requested) == ElementTheme::Dark;
    root.Background(dark ? blend(rgb(0x19395a), rgb(0x091729)) : blend(rgb(0xe1efff), rgb(0xf7fbff)));
    rail.Background(Brush(dark ? rgb(0x1a3048, 215) : rgb(0xffffff, 155)));
    workspaceFrame.Background(Brush(dark ? rgb(0x09182b, 195) : rgb(0xffffff, 172)));
    for (auto const &border : {rail, workspaceFrame})
        border.BorderBrush(Brush(dark ? rgb(0x3a526c) : rgb(0xc2d9f8)));
    render();
}
static DWORD restorePage();
// A second launch may only raise a window from this executable. Never
// forward command lines, subscription URLs or mutable state between processes.
static bool raiseExisting() {
    struct Target {
        wchar_t path[32768]{};
        HWND window{};
    } target;
    auto length = GetModuleFileNameW(nullptr, target.path, static_cast<DWORD>(std::size(target.path)));
    if (length == 0 || length >= std::size(target.path))
        return false;
    EnumWindows(
        [](HWND window, LPARAM context) -> BOOL {
            auto &match = *reinterpret_cast<Target *>(context);
            DWORD process{};
            if (!GetWindowThreadProcessId(window, &process) || process == GetCurrentProcessId())
                return TRUE;
            wchar_t name[64]{};
            if (!GetClassNameW(window, name, 64) || wcscmp(name, L"WinUIDesktopWin32WindowClass") != 0)
                return TRUE;
            auto handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process);
            if (!handle)
                return TRUE;
            wchar_t image[32768]{};
            DWORD capacity = static_cast<DWORD>(std::size(image));
            bool same =
                QueryFullProcessImageNameW(handle, 0, image, &capacity) && _wcsicmp(image, match.path) == 0;
            CloseHandle(handle);
            if (!same)
                return TRUE;
            match.window = window;
            return FALSE;
        },
        reinterpret_cast<LPARAM>(&target));
    if (!target.window)
        return false;
    ShowWindowAsync(target.window, SW_RESTORE);
    if (!SetForegroundWindow(target.window)) {
        // Windows may decline foreground activation for a background launch.
        FLASHWINFO signal{sizeof(FLASHWINFO), target.window, FLASHW_TRAY, 2, 0};
        FlashWindowEx(&signal);
    }
    return true;
}
void Shell::launch() {
    wchar_t tag[LOCALE_NAME_MAX_LENGTH]{};
    if (!GetUserDefaultLocaleName(tag, LOCALE_NAME_MAX_LENGTH))
        throw_last_error();
    std::wstring_view lang(tag);
    if (lang.starts_with(L"zh"))
        setLanguage(lang == L"zh-TW" || lang == L"zh-HK" || lang == L"zh-MO" || lang.starts_with(L"zh-Hant")
                        ? L"zh-Hant"
                        : L"zh-Hans");
    else
        setLanguage(lang.starts_with(L"ja") ? L"ja" : L"en");
    auto saved = restorePage();
    page = saved & 15;
    generalSettings = (saved & 16) != 0;
    diagnostic = (saved & 32) != 0;
    window.Title(L"Clash for Windows");
    check_hresult(window.as<IWindowNative>()->get_WindowHandle(&hwnd));
    taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    if (!taskbarCreated)
        throw_last_error();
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
    Automation::AutomationProperties::SetAutomationId(warning, L"DesktopWarning");
    warning.TextWrapping(TextWrapping::Wrap);
    warning.Visibility(Visibility::Collapsed);
    warning.Foreground(Brush(rgb(0xd07828)));
    add(main, warning);
    add(main, body);
    scroll.Content(main);
    scroll.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
    scroll.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
    rail = panel(nav, 10);
    workspaceFrame = panel(scroll, 16);
    auto container = columns(rail, workspaceFrame, 196, true);
    root.Children().Append(container);
    root.SizeChanged([this](auto &&, SizeChangedEventArgs const &change) {
        if ((change.PreviousSize().Width < 1000) != (change.NewSize().Width < 1000))
            render();
    });
    root.ActualThemeChanged([this](auto &&, auto &&) {
        // Let WinUI finish updating the inherited theme before rebuilding
        // children. Explicit choices are applied by applyPreferences.
        if (!queue.TryEnqueue([this] {
                if (owner == this && root.RequestedTheme() == ElementTheme::Default &&
                    dark != (root.ActualTheme() == ElementTheme::Dark))
                    theme();
            }))
            error(tr(L"Service busy or unavailable"));
    });
    shortcuts();
    root.AllowDrop(true);
    root.DragOver([this](auto const &, DragEventArgs const &args) {
        using namespace winrt::Windows::ApplicationModel::DataTransfer;
        if (ready && !editing && root.Children().Size() == 1 &&
            args.DataView().Contains(StandardDataFormats::StorageItems()))
            args.AcceptedOperation(DataPackageOperation::Copy);
    });
    root.Drop([this](auto const &, DragEventArgs const &args) {
        if (ready && !editing && root.Children().Size() == 1)
            dropFiles(this, args);
    });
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
    auto admission = cfw_start(notify, schedule);
    if (admission == CFW_START_EXISTING) {
        if (!raiseExisting())
            MessageBoxW(hwnd, tr(L"Another session is running"), L"Clash for Windows",
                        MB_OK | MB_ICONINFORMATION);
        dispose();
        Application::Current().Exit();
        return;
    }
    if (admission != CFW_START_PRIMARY)
        throw hresult_error(E_FAIL, tr(L"Rust startup failed"));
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
        chartWidth = -1;
        selection.clear();
        if (page == 5 && !diagnostic) {
            render();
            return;
        }
    }
    auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now - started).count();
    auto metrics = object(frame, L"rate");
    clock.Text(wstring(tr(L"Uptime")) +
               std::format(L"   {:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60));
    up.Text(L"↑  " + rate(metrics, L"up"));
    down.Text(L"↓  " + rate(metrics, L"down"));
    if (readDown) {
        readDown.Text(L"↓ " + rate(metrics, L"down"));
        readUp.Text(L"↑ " + rate(metrics, L"up"));
        count.Text(wstring(tr(L"Live connections")) + L"   " + text(frame, L"count", L"—"));
        if (chartWidth != chart.ActualWidth() || lastPlot != lastFrame ||
            (!frame.HasKey(L"history") && totals.Text().empty())) {
            lastPlot = lastFrame;
            chartWidth = chart.ActualWidth();
            plot();
        }
    }
}
void Shell::render() {
    // A background settings/engine read can complete while traffic is
    // arriving. Preserve command targets unless their controls, captured
    // options, or full stream provenance actually changed.
    if (page == 5 && !diagnostic) {
        ConnectionToolbar current{localeIndex, dark, ready, paused, descending,
                                  root.ActualWidth() < 1000, showProcess, connectionOrder, query,
                                  text(object(settings, L"settings"), L"font_family"),
                                  text(object(object(engine, L"snapshot"), L"state"), L"state")};
        bool unchanged = (!stream.Size() && !toolbarBinding.Size()) ||
                         sameStream(stream, toolbarBinding);
        if (liveRows && unchanged && lastToolbar && *lastToolbar == current) {
            updateConnectionRows();
            stat();
            return;
        }
        toolbarBinding = stream;
        lastToolbar = std::move(current);
    } else if (lastToolbar) {
        lastToolbar.reset();
        toolbarBinding = Json{};
    }
    std::optional<GeneralState> nextGeneral;
    if (page == 0 && generalSettings) {
        auto snapshot = object(engine, L"snapshot");
        nextGeneral = GeneralState{localeIndex,
                                   dark,
                                   ready,
                                   editing,
                                   savingPreferences,
                                   connected,
                                   proxy,
                                   tunnel,
                                   flag(engine, L"startup_recovery_available"),
                                   root.ActualWidth(),
                                   root.ActualHeight(),
                                   object(snapshot, L"state").Stringify(),
                                   field(snapshot, L"desired_mode").Stringify(),
                                   object(engine, L"capabilities").Stringify(),
                                   runtime.Stringify(),
                                   object(settings, L"settings").Stringify()};
        if (nextGeneral == lastGeneral) {
            stat();
            return;
        }
    }
    lastGeneral.reset();
    const std::vector<wstring> titles{tr(L"General"),   tr(L"Proxies"),  tr(L"Profiles"),
                                      tr(L"Providers"), tr(L"Logs"),     tr(L"Connections"),
                                      tr(L"Rules"),     tr(L"Settings"), tr(L"About & Feedback")};

    body.Children().Clear();
    liveRows.reset();
    liveCount = nullptr;
    progressLabel = nullptr;
    nav.Children().Clear();
    readDown = nullptr;
    chart = nullptr;
    chartWidth = -1;
    totals = nullptr;
    auto speeds = stack(6);
    speeds.Margin(Thickness{24, 12, 0, 16});
    up = label(L"", 15);
    down = label(L"", 15);
    add(speeds, up);
    add(speeds, down);
    add(nav, speeds);
    nav.Spacing(std::clamp((root.ActualHeight() - 605.) / 11., 5., 15.));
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
        if (page != i) {
            b.Background(Brush(rgb(0, 0)));
            b.BorderBrush(Brush(rgb(0, 0)));
        }
        Automation::AutomationProperties::SetName(b, titles[i]);
        add(nav, b);
    }
    clock = label(L"", 12, false, true);
    clock.Margin(Thickness{10, 16, 0, 0});
    add(nav, clock);
    auto tag = text(object(object(engine, L"snapshot"), L"state"), L"state");
    auto phase = connected          ? (tag == L"local_proxy_active" ? tr(L"Local proxy") : tr(L"Connected"))
                 : tag == L"off"    ? tr(L"Disconnected")
                 : tag == L"failed" ? tr(L"Connection failed")
                 : tag.empty()      ? tr(L"Unavailable")
                                    : tr(L"Switching…");
    status = label(wstring(L"●  ") + phase, 14, true);
    status.Margin(Thickness{10, 6, 0, 0});
    add(nav, status);
    auto head = stack(8, true);
    auto title = label(page == 0 ? L"Clash for Windows" : titles[page],
                       root.ActualWidth() > 0 && root.ActualWidth() < 1000 ? 20 : 25, true);
    add(head, title);
    if (page == 0 || page == 5) {
        bool choice = page == 0 ? generalSettings : !diagnostic;
        add(head, button(
                      page == 0 ? tr(L"General settings") : tr(L"Live connections"),
                      [this] {
                          generalSettings = page == 0 || generalSettings;
                          if (page == 5)
                              diagnostic = false;
                          navigate(page);
                      },
                      choice));
        add(head, button(
                      page == 0 ? tr(L"Overview") : tr(L"Connection diagnostics"),
                      [this] {
                          if (page == 0)
                              generalSettings = false;
                          else
                              diagnostic = true;
                          navigate(page);
                      },
                      !choice));
    }
    auto reload = button(tr(L"Reload"), [this] { refresh(); });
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
    lastGeneral = std::move(nextGeneral);
}
#include "forms.inl"
#include "proxies.inl"
#include "pages.inl"
#include "tools.inl"

// The programmatic host must expose the WinUI metadata used by built-in
// control templates. There is no generated App.xaml to register it for us.
struct App : ApplicationT<App, Markup::IXamlMetadataProvider> {
    XamlTypeInfo::XamlControlsXamlMetaDataProvider provider{};
    Markup::IXamlType GetXamlType(winrt::Windows::UI::Xaml::Interop::TypeName const &type) {
        return provider.GetXamlType(type);
    }
    Markup::IXamlType GetXamlType(hstring const &name) {
        return provider.GetXamlType(name);
    }
    com_array<Markup::XmlnsDefinition> GetXmlnsDefinitions() {
        return provider.GetXmlnsDefinitions();
    }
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
// The finisher is a single copied EXE. Resolve the two SDK exports only
// for the GUI, from the application directory, never the working directory.
class Bootstrap final {
    using Initialize = decltype(&MddBootstrapInitialize);
    using Shutdown = decltype(&MddBootstrapShutdown);
    Shutdown shutdown;

  public:
    Bootstrap() {
        // Keep the runtime mapped until process termination (WinRT cleanup).
        HMODULE dll = LoadLibraryExW(L"Microsoft.WindowsAppRuntime.Bootstrap.dll", nullptr,
                                     LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!dll)
            throw_last_error();
        const auto initialize = std::bit_cast<Initialize>(GetProcAddress(dll, "MddBootstrapInitialize"));
        if (!initialize)
            throw_last_error();
        shutdown = std::bit_cast<Shutdown>(GetProcAddress(dll, "MddBootstrapShutdown"));
        if (!shutdown)
            throw_last_error();
        check_hresult(initialize(0x00010008, nullptr, PACKAGE_VERSION{}));
    }
    Bootstrap(Bootstrap const &) = delete;
    Bootstrap &operator=(Bootstrap const &) = delete;
    ~Bootstrap() {
        shutdown();
    }
};
} // namespace desktop
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    using namespace winrt;
    cfw_prepare_launch();
    try {
        init_apartment(apartment_type::single_threaded);
        desktop::Bootstrap bootstrap;
        winrt::Microsoft::UI::Xaml::Application::Start([](auto &&) { make<desktop::App>(); });
        return 0;
    } catch (hresult_error const &error) {
        MessageBoxW(nullptr, error.message().c_str(), L"Clash for Windows", MB_OK | MB_ICONERROR);
        return 1;
    }
}
