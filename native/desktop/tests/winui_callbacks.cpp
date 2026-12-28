// Compile the shipping XAML and callback code into an independent executable.
// Only this translation unit resolves Shell::call to the controlled transport
// below. No test mode, pipe or command overrides exist in the installed app.
#include "../windows/platform.h"
#include <iostream>
#include <stdexcept>
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Provider.h>

namespace desktop {
static std::map<uint64_t, std::string> requests;
static bool cfw_call(uint64_t id, uint8_t const *bytes, size_t length) {
    return requests.emplace(id, std::string(reinterpret_cast<char const *>(bytes), length)).second;
}
} // namespace desktop
#include "../windows/main.cpp"

namespace desktop::test {
static int result = 1;
static void check(bool ok, std::string const &what) {
    if (!ok)
        throw std::runtime_error(what);
}

// Wait behind the peer's dispatched Click, on the original XAML thread.
struct Idle {
    bool await_ready() const noexcept { return false; }
    void await_suspend(std::coroutine_handle<> next) const {
        check(queue.TryEnqueue(Microsoft::UI::Dispatching::DispatcherQueuePriority::Low,
                               [next] { next.resume(); }), "dispatcher rejected continuation");
    }
    void await_resume() const noexcept {}
};

template <class T, class Predicate>
static T findControl(UIElement const &element, Predicate const &match) {
    if (!element)
        return nullptr;
    if (auto value = element.try_as<T>(); value && match(value))
        return value;
    if (auto panel = element.try_as<Panel>()) {
        for (auto const &child : panel.Children())
            if (auto found = findControl<T>(child, match))
                return found;
    } else if (auto border = element.try_as<Border>())
        return findControl<T>(border.Child(), match);
    else if (auto content = element.try_as<ContentControl>()) {
        if (auto child = content.Content().try_as<UIElement>())
            return findControl<T>(child, match);
    }
    return nullptr;
}
static Button option(UIElement const &root, wstring const &caption) {
    return findControl<Button>(root, [&](Button const &b) {
        return unbox_value_or<hstring>(b.Content(), L"") == caption;
    });
}
static Button required(UIElement const &root, wstring const &caption) {
    auto button = option(root, caption);
    check(button != nullptr, "missing button " + to_string(hstring(caption)));
    return button;
}
static void click(Button const &button) {
    check(button.IsEnabled(), "invoked disabled button");
    Automation::Peers::ButtonAutomationPeer(button).as<Automation::Provider::IInvokeProvider>().Invoke();
}
static UIElement sheet(Shell const &s) {
    check(s.root.Children().Size() == 2, "expected an open sheet");
    return s.root.Children().GetAt(1);
}
static TextBox editor(Shell const &s) {
    auto box = findControl<TextBox>(sheet(s), [](auto const &) { return true; });
    check(box != nullptr, "missing sheet editor");
    return box;
}
static void validation(Shell const &s, wstring const &reason) {
    auto message = findControl<TextBlock>(sheet(s), [](TextBlock const &block) {
        return Automation::AutomationProperties::GetAutomationId(block) == L"SheetValidation";
    });
    check(message && message.Visibility() == Visibility::Visible && message.Text() == reason,
          "failure missing from open sheet");
}
static std::vector<uint64_t> sent(wstring const &command) {
    std::vector<uint64_t> ids;
    for (auto const &[id, bytes] : requests)
        if (text(Json::Parse(to_hstring(bytes)), L"command") == command)
            ids.push_back(id);
    return ids;
}
static uint64_t one(wstring const &command) {
    auto ids = sent(command);
    check(ids.size() == 1, "expected one " + to_string(hstring(command)) +
                           ", got " + std::to_string(ids.size()));
    return ids.front();
}
static Json args(uint64_t id) {
    return Json::Parse(to_hstring(requests.at(id))).GetNamedObject(L"args");
}
static void reply(Shell &s, uint64_t id, IJsonValue const &data = Json{}, bool failed = false) {
    check(requests.erase(id) == 1 && s.pending.contains(id), "reply did not have a live request");
    Json packet;
    packet.Insert(L"id", Value::CreateNumberValue(static_cast<double>(id)));
    packet.Insert(failed ? L"error" : L"data", data);
    s.receive(packet);
    check(!s.pending.contains(id), "callback was not consumed");
}
static void reject(Shell &s, uint64_t id) {
    reply(s, id, Value::CreateStringValue(L"controlled failure"), true);
    check(s.warning.Text() == L"controlled failure" && s.warning.Visibility() == Visibility::Visible,
          "command rejection was not shown");
}
static void quiescent(Shell const &s) {
    check(s.pending.empty() && requests.empty() && !s.editing && !s.refreshing &&
              !s.savingSheet && s.root.Children().Size() == 1, "unresolved action or open sheet");
}
static Json profile() {
    return Json::Parse(LR"({"profiles":[{"id":"A","name":"Alpha","source_kind":"subscription","active":true}]})");
}
static Json off() {
    return Json::Parse(LR"({"snapshot":{"state":{"state":"off"}}})");
}
static void refreshOff(Shell &s) {
    reply(s, one(L"read_runtime_settings_snapshot"));
    reply(s, one(L"read_settings_snapshot"),
          Json::Parse(LR"({"resolved_locale":"en","settings":{"theme":"light","check_for_updates":false}})"));
    reply(s, one(L"profiles_snapshot"), s.profiles);
    reply(s, one(L"engine_snapshot"), off());
    if (s.page == 2)
        reply(s, one(L"subscription_updates"));
}

static IAsyncAction updates(Shell &s) {
    s.page = 8;
    s.update = Json::Parse(LR"({"available":true,"version":"1.2.3"})");
    s.render();
    for (bool failed : {false, true}) {
        auto release = required(s.body, s.tr(L"Release page"));
        click(release);
        click(release);
        co_await Idle{};
        auto id = one(L"open_available_update");
        check(s.openingRelease && text(args(id), L"expected_version") == L"1.2.3", "release request");
        s.render();
        check(!required(s.body, s.tr(L"Release page")).IsEnabled(), "release enabled in flight");
        if (failed)
            reject(s, id);
        else
            reply(s, id);
        check(!s.openingRelease && required(s.body, s.tr(L"Release page")).IsEnabled(), "release stuck");
    }
    click(required(s.body, s.tr(L"Release page")));
    co_await Idle{};
    reply(s, one(L"open_available_update"));
    quiescent(s);
    std::cout << "PASS CFW-33 release click deduplication and retry" << std::endl;

    auto install = wstring(s.tr(L"Install and restart")) + L" · 1.2.3";
    s.stagedVersion = L"1.2.3";
    s.render();
    auto cancel = required(s.body, s.tr(L"Cancel download"));
    check(required(s.body, install).IsEnabled(), "staged job missing");
    click(cancel);
    co_await Idle{};
    check(!option(s.body, install) && s.stagedVersion.empty(), "stale install during cancel");
    reject(s, one(L"cancel_update_install"));
    check(!option(s.body, install) && !s.cancelError.empty(), "stale install after failed cancel");
    reject(s, one(L"resolve_update_install"));
    check(!option(s.body, install), "ambiguous review restored install");
    click(required(s.body, s.tr(L"Retry")));
    co_await Idle{};
    reply(s, one(L"resolve_update_install"),
          Json::Parse(LR"({"outcome":{"state":"none"},"pending":{"phase":"staged","version":"1.2.3"}})"));
    check(required(s.body, install).IsEnabled(), "confirmed staged job not restored");
    click(required(s.body, s.tr(L"Cancel download")));
    co_await Idle{};
    reply(s, one(L"cancel_update_install"), with(L"cancelled", L"staged"));
    check(!option(s.body, install) && s.cancelError.empty(), "completed cancel");
    quiescent(s);
    std::cout << "PASS CFW-42 cancel failure, failed review, reconfirmation and cleanup" << std::endl;
}

static IAsyncAction editors(Shell &s) {
    s.page = 2;
    s.profiles = profile();
    s.render();
    auto doc = with(L"id", L"A");
    doc.Insert(L"name", Value::CreateStringValue(L"Alpha"));
    doc.Insert(L"digest", Value::CreateStringValue(L"revision"));
    doc.Insert(L"body", Value::CreateStringValue(
        LR"({"outbounds":[{"tag":"route","route":{}}],"route":{"final":"route"}})"));
    click(required(s.body, s.tr(L"Edit route section")));
    co_await Idle{};
    reply(s, one(L"read_profile_text"), doc);
    auto box = editor(s);
    check(box.SelectedText() == LR"("route":)" &&
              box.SelectionStart() == static_cast<int32_t>(wstring(box.Text()).rfind(L"\"route\":")),
          "root selection landed on a nested key");
    std::cout << "PASS CFW-18 selected the root route key in the XAML editor" << std::endl;

    s.editProfile(with(L"id", L"B"), L"");
    click(required(sheet(s), s.tr(L"Cancel")));
    co_await Idle{};
    auto other = Json::Parse(doc.Stringify());
    other.SetNamedValue(L"id", Value::CreateStringValue(L"B"));
    reply(s, one(L"read_profile_text"), other);
    check(s.root.Children().Size() == 1, "closed editor reopened");
    s.editProfile(with(L"id", L"A"), L"");
    const auto late = one(L"read_profile_text");
    s.navigate(4);
    s.navigate(2);
    click(required(s.body, s.tr(L"Rename")));
    co_await Idle{};
    editor(s).Text(L"fresh");
    reply(s, late, doc);
    check(editor(s).Text() == L"fresh", "late editor replaced active draft");
    click(required(sheet(s), s.tr(L"Cancel")));
    co_await Idle{};
    quiescent(s);
    std::cout << "PASS CFW-07 dismissed and superseded editor replies" << std::endl;

    doc.Insert(L"source_url", Value::CreateStringValue(L"https://example.invalid/initial"));
    doc.Insert(L"source_revision", with(L"revision", L"original"));
    for (bool firstUrl : {false, true}) {
        for (bool first : {true, false}) {
            bool url = first == firstUrl;
            click(required(s.body, url ? s.tr(L"Change subscription URL") : s.tr(L"Rename")));
            co_await Idle{};
            if (url)
                reply(s, one(L"read_profile_text"), doc);
            wstring value = url ? L"https://example.invalid/changed" : L"New name";
            editor(s).Text(value);
            auto submit = required(sheet(s), s.tr(L"Apply"));
            click(submit);
            co_await Idle{};
            if (!first) {
                validation(s, s.tr(L"Service busy or unavailable"));
                auto old = one(L"update_profile_info");
                check(!args(old).HasKey(url ? L"url" : L"name"), "second edit escaped while busy");
                reply(s, old);
                refreshOff(s);
                check(editor(s).Text() == value && !s.editing, "pending draft lost after refresh");
                click(submit);
                co_await Idle{};
            }
            auto out = args(one(L"update_profile_info"));
            check(s.editing && s.root.Children().Size() == 1 && text(out, L"id") == L"A" &&
                      text(out, url ? L"url" : L"name") == value &&
                      (!url || text(object(out, L"source_revision"), L"revision") == L"original"),
                  "wrong metadata write");
        }
        reply(s, one(L"update_profile_info"));
        refreshOff(s);
        quiescent(s);
    }
    std::cout << "PASS CFW-20 both pending rename and URL drafts survived refresh" << std::endl;

    s.confirmRepair(L"preferences", L"invalid");
    auto confirm = required(sheet(s), s.tr(L"Confirm"));
    click(confirm);
    co_await Idle{};
    auto failed = one(L"replace_unreadable_settings");
    reject(s, failed);
    check(!s.savingSheet, "failed settings repair remained busy");
    validation(s, L"controlled failure");
    click(confirm);
    co_await Idle{};
    auto retry = one(L"replace_unreadable_settings");
    check(retry != failed && text(args(retry), L"file") == L"preferences", "repair used stale request");
    reply(s, retry, Json::Parse(LR"({"file":"preferences","kept_as":"saved-copy"})"));
    auto saved = findControl<TextBlock>(sheet(s), [](TextBlock const &b) { return b.Text() == L"saved-copy"; });
    check(saved != nullptr, "no recovery copy shown");
    click(required(sheet(s), s.tr(L"Close")));
    co_await Idle{};
    refreshOff(s);
    quiescent(s);
    std::cout << "PASS CFW-49 in-place settings repair retry" << std::endl;
}

static IAsyncAction providers(Shell &s) {
    s.page = 3;
    auto data = Json::Parse(
        LR"({"selection":{"profile_id":"A","revision":"one"},"proxy_providers":[{"name":"Source"}],"rule_providers":[]})");
    s.readProviders();
    reply(s, one(L"providers_snapshot"), data);
    auto retained = required(s.body, s.tr(L"Update"));
    click(retained);
    co_await Idle{};
    auto updateId = one(L"update_proxy_provider");
    check(text(object(args(updateId), L"expected"), L"revision") == L"one", "unbound provider");
    reply(s, updateId);
    refreshOff(s);
    reject(s, one(L"providers_snapshot"));
    auto cached = findControl<TextBlock>(s.body, [](TextBlock const &b) { return b.Text() == L"Source"; });
    auto stale = findControl<TextBlock>(s.body, [&](TextBlock const &b) {
        return wstring(b.Text()).starts_with(s.tr(L"Out of date"));
    });
    check(cached && stale && !option(s.body, s.tr(L"Update")), "stale provider not read-only");
    click(retained);
    co_await Idle{};
    quiescent(s);
    s.profiles = Json::Parse(LR"({"profiles":[{"id":"B","active":true}]})");
    s.readProviders();
    s.render();
    check(!s.providers.Size() && !option(s.body, s.tr(L"Update")), "old provider survived switch");
    auto binding = object(data, L"selection");
    binding.SetNamedValue(L"profile_id", Value::CreateStringValue(L"B"));
    binding.SetNamedValue(L"revision", Value::CreateStringValue(L"two"));
    reply(s, one(L"providers_snapshot"), data);
    click(retained);
    co_await Idle{};
    quiescent(s);
    click(required(s.body, s.tr(L"Update")));
    co_await Idle{};
    auto fresh = one(L"update_proxy_provider");
    auto expected = object(args(fresh), L"expected");
    check(text(expected, L"profile_id") == L"B" && text(expected, L"revision") == L"two",
          "rebound provider has the old identity");
    reject(s, fresh);
    quiescent(s);
    std::cout << "PASS CFW-06/24 stale list, retained row and rebinding" << std::endl;
}

static Json binding(bool logs, unsigned id) {
    auto data = Json::Parse(LR"({"runtime":{"ready":true,"owner":"user","config_digest":"digest","context":{"generation":1,"config_epoch":1,"installation_id":"test"}}})");
    data.Insert(L"stream", Value::CreateStringValue(logs ? L"logs" : L"connections"));
    data.Insert(L"stream_id", Value::CreateNumberValue(id));
    return data;
}
static void sample(Shell &s, bool logs, unsigned id, wstring const &value) {
    Json event = with(L"event", logs ? L"cfw://log-lines" : L"cfw://connections-snapshot");
    Json data;
    data.Insert(L"provenance", binding(logs, id));
    if (logs) {
        Array batch;
        batch.Append(with(L"message", value));
        data.Insert(L"payload", batch);
    } else {
        auto frame = with(L"sample", value);
        frame.Insert(L"connections", Array{});
        data.Insert(L"payload", frame);
    }
    event.Insert(L"data", data);
    s.receive(event);
}
static IAsyncAction streams(Shell &s) {
    s.connected = true;
    for (bool logs : {false, true}) {
        s.page = logs ? 4 : 5;
        s.render();
        auto start = logs ? L"start_log_stream" : L"start_connections_stream";
        auto stop = logs ? L"stop_log_stream" : L"stop_connections_stream";
        s.startStream(logs);
        reject(s, one(start));
        auto retry = required(s.body, s.tr(L"Retry"));
        click(retry);
        click(retry);
        co_await Idle{};
        reply(s, one(start), binding(logs, 1));
        sample(s, logs, 1, L"first");
        check(logs ? s.logs.size() == 1 && s.logs.back().display.ends_with(L"first")
                   : text(s.frame, L"sample") == L"first", "no data after retry");
        click(required(s.body, s.tr(L"Pause")));
        co_await Idle{};
        auto pause = one(stop);
        check(sameStream(object(args(pause), L"expected"), binding(logs, 1)), "wrong stream stopped");
        reply(s, pause);
        sample(s, logs, 1, L"paused");
        check(logs ? s.logs.size() == 1 : text(s.frame, L"sample") != L"paused", "accepted paused data");
        click(required(s.body, s.tr(L"Resume")));
        co_await Idle{};
        reply(s, one(start), binding(logs, 2));
        sample(s, logs, 2, L"current");
        sample(s, logs, 1, L"stale");
        check(logs ? s.logs.size() == 2 && s.logs.back().display.ends_with(L"current")
                   : text(s.frame, L"sample") == L"current", "wrong data after resume");
        check(required(s.body, s.tr(L"Pause")).IsEnabled() &&
                  sameStream(logs ? s.logStream : s.stream, binding(logs, 2)), "resume did not bind");
        quiescent(s);
    }
    std::cout << "PASS CFW-39 both streams retry once, pause and resume" << std::endl;
}
static Json groups(wstring const &kind, wstring const &now) {
    auto data = Json::Parse(LR"({"proxies":{"groups":[{"name":"Group","options":["A","B"]}]}})");
    auto group = array(object(data, L"proxies"), L"groups").GetObjectAt(0);
    group.Insert(L"kind", Value::CreateStringValue(kind));
    group.Insert(L"now", Value::CreateStringValue(now));
    return data;
}
static Button node(Shell const &s, wstring const &name) {
    return required(s.body, name + L"     " + s.tr(L"Untested"));
}
static IAsyncAction selections(Shell &s) {
    s.shortcuts();
    unsigned proxyKeys = 0;
    for (auto const &key : s.root.KeyboardAccelerators()) {
        if (key.Key() == winrt::Windows::System::VirtualKey::Number2 &&
            key.Modifiers() == winrt::Windows::System::VirtualKeyModifiers::Control &&
            key.IsEnabled())
            ++proxyKeys;
    }
    check(proxyKeys == 1, "missing or duplicate Ctrl+2 accelerator");
    s.page = 1;
    s.profiles = profile();
    s.controller = groups(L"URLTest", L"A");
    s.readController();
    auto late = one(L"controller_snapshot");
    s.navigate(4);
    auto sidebar = findControl<Button>(s.nav, [&](Button const &b) {
        return Automation::AutomationProperties::GetName(b) == s.tr(L"Proxies");
    });
    check(sidebar != nullptr, "missing sidebar");
    click(sidebar);
    co_await Idle{};
    auto reads = sent(L"controller_snapshot");
    check(reads.size() == 2 && reads.front() == late, "return did not start a fresh read");
    reply(s, reads.back(), groups(L"URLTest", L"B"));
    reply(s, late, groups(L"URLTest", L"A"));
    check(Automation::AutomationProperties::GetItemStatus(node(s, L"B")) == s.tr(L"Selected") &&
              !node(s, L"B").IsEnabled(), "late group overwrote current member");
    s.navigate(4);
    s.navigate(1);
    reply(s, one(L"controller_snapshot"), groups(L"URLTest", L"A"));
    check(Automation::AutomationProperties::GetItemStatus(node(s, L"A")) == s.tr(L"Selected"),
          "subsequent navigation did not reread");
    quiescent(s);
    std::cout << "PASS CFW-53 sidebar navigation, fresh URLTest member and late reply" << std::endl;

    s.connected = false;
    s.clearStreams();
    s.engine = off();
    s.controller = groups(L"selector", L"B");
    s.render();
    for (auto name : {L"A", L"B"}) {
        click(node(s, name));
        co_await Idle{};
        auto id = one(L"select_proxy");
        check(!node(s, L"B").IsEnabled() && s.editing &&
                  text(args(id), L"proxy") == name && text(args(id), L"profile_id") == L"A",
              "offline writes not serialized");
        reply(s, id, Json::Parse(LR"({"live_changed":false})"));
        refreshOff(s);
        auto selection = with(L"Group", name);
        Json doc;
        doc.Insert(L"proxy_selections", selection);
        doc.Insert(L"body", Value::CreateStringValue(
            LR"({"outbounds":[{"type":"selector","tag":"Group","outbounds":["A","B"]}]})"));
        reply(s, one(L"read_profile_text"), doc);
        check(node(s, name).IsEnabled() &&
                  Automation::AutomationProperties::GetItemStatus(node(s, name)) == s.tr(L"Selected"),
              "saved selection not reflected after selection reload");
        quiescent(s);
    }
    std::cout << "PASS CFW-21 offline selection locks and reloads" << std::endl;
}

static IAsyncAction cleanup(Shell &s) {
    enum class Case { Change, SaveError, Retry, Replaced, Paused, Disabled };
    for (auto variant : {Case::Change, Case::SaveError, Case::Retry,
                         Case::Replaced, Case::Paused, Case::Disabled}) {
        s.page = 1;
        s.connected = true;
        s.paused = false;
        s.breakOnProxyChange = true;
        s.stream = binding(false, 4);
        s.controller = groups(L"selector", variant == Case::Retry ? L"B" : L"A");
        s.frame = Json::Parse(LR"({"connections":[{"id":"active"}]})");
        s.lastFrame = std::chrono::steady_clock::now();
        s.render();
        click(node(s, L"B"));
        co_await Idle{};
        const auto id = one(L"select_proxy");
        check(s.editing && text(args(id), L"proxy") == L"B", "wrong live selection");
        s.navigate(4);
        if (variant == Case::Replaced)
            s.stream = binding(false, 5);
        s.paused = variant == Case::Paused;
        s.breakOnProxyChange = variant != Case::Disabled;
        // A receipt must remain an opaque string, including its low digits.
        auto change = Json::Parse(LR"({"live_changed":true,"close_before_ns":"1798354161713570007"})");
        if (variant == Case::Retry)
            change = Json::Parse(LR"({"live_changed":false,"close_before_ns":null})");
        if (variant == Case::SaveError)
            change.Insert(L"save_error", Value::CreateStringValue(L"not persisted"));
        reply(s, id, change);
        check(sent(L"close_all_connections").empty(), "automatic cleanup used close all");
        if (variant == Case::Change || variant == Case::SaveError) {
            auto close = one(L"close_previous_connections");
            auto target = args(close);
            check(s.editing && target.Size() == 2 &&
                      sameStream(object(target, L"expected"), binding(false, 4)) &&
                      text(target, L"before_ns") == L"1798354161713570007", "wrong cleanup target");
            reply(s, close);
            if (variant == Case::SaveError)
                check(s.warning.Visibility() == Visibility::Visible && s.warning.Text() == L"not persisted",
                      "cleanup concealed the save error");
        } else {
            check(sent(L"close_previous_connections").empty(), "unauthorized second cleanup");
        }
        refreshOff(s);
        quiescent(s);
    }
    std::cout << "PASS NET-03/04 one scoped cleanup on switch even when saving fails, none on retry" << std::endl;
}

// Reuse actual controls across a new traffic sample, an unrelated arrival
// and its removal. A held control must stop working when its row is retired.
static IAsyncAction trafficRows(Shell &s) {
    s.clearStreams();
    s.page = 5;
    s.connected = true;
    s.paused = s.diagnostic = s.showProcess = false;
    s.stream = binding(false, 20);
    auto draw = [&](unsigned n, bool extra, bool replaced) {
        auto first = Json::Parse(
            LR"({"id":"one","start":"original","started_ms":10,"metadata":{"host":"first.example","processPath":"private.exe"},"chains":["A"],"rule":"final","upload":12})");
        if (replaced)
            first.SetNamedValue(L"start", Value::CreateStringValue(L"replacement"));
        first.Insert(L"download", Value::CreateNumberValue(n));
        Json speed;
        speed.Insert(L"down", Value::CreateNumberValue(n));
        speed.Insert(L"up", Value::CreateNumberValue(0));
        first.Insert(L"rate", speed);
        Array entries;
        entries.Append(first);
        if (extra)
            entries.Append(Json::Parse(LR"({"id":"two","start":"other","started_ms":2,"metadata":{"host":"second.example"}})"));
        Json frame;
        frame.Insert(L"connections", entries);
        frame.Insert(L"count", Value::CreateNumberValue(entries.Size()));
        s.frame = frame;
        s.lastFrame = std::chrono::steady_clock::now();
        s.render();
    };
    auto visible = [&] {
        auto match = findControl<Button>(s.body, [](Button const &b) {
            return wstring(unbox_value_or<hstring>(b.Content(), L"")).find(L"first.example") != wstring::npos;
        });
        check(match != nullptr, "live connection row missing");
        return match;
    };
    draw(1, false, false);
    auto row = visible();
    click(row);
    co_await Idle{};
    auto open = one(L"inspect_connection");
    check(text(args(open), L"id") == L"one", "wrong inspection target");
    reply(s, open);
    auto detail = required(s.body, s.tr(L"Details"));
    for (unsigned n = 2; n <= 8; ++n) {
        draw(n, n % 2 == 0, false);
        check(visible() == row && required(s.body, s.tr(L"Details")) == detail,
              "a traffic sample replaced an active command target");
        check(wstring(unbox_value<hstring>(row.Content())).ends_with(to_wstring(n) + L" B/s"),
              "row did not receive the current speed");
    }
    click(detail);
    co_await Idle{};
    auto info = findControl<TextBlock>(sheet(s), [](TextBlock const &b) {
        return Automation::AutomationProperties::GetAutomationId(b) == L"DesktopInfoText";
    });
    check(info != nullptr, "no connection details");
    auto displayed = Json::Parse(info.Text());
    check(displayed.GetNamedNumber(L"download") == 8 &&
              !displayed.GetNamedObject(L"metadata").HasKey(L"processPath"),
          "stale detail or hidden process disclosed");
    draw(9, false, false);
    click(required(sheet(s), s.tr(L"Close")));
    co_await Idle{};
    check(visible() == row, "lost row after closing detail");
    click(row);
    co_await Idle{};
    auto clear = one(L"inspect_connection");
    check(!args(clear).HasKey(L"id") && !option(s.body, s.tr(L"Details")), "deselect after close failed");
    reply(s, clear);
    click(row);
    co_await Idle{};
    reply(s, one(L"inspect_connection"));
    click(required(s.body, s.tr(L"Close this connection")));
    co_await Idle{};
    draw(10, false, true);
    check(visible() != row && !option(s.body, s.tr(L"Details")), "reused id kept the previous row");
    click(required(sheet(s), s.tr(L"Confirm")));
    co_await Idle{};
    validation(s, s.tr(L"Network changed"));
    check(sent(L"close_connection").empty(), "old confirmation closed a replacement connection");
    click(required(sheet(s), s.tr(L"Cancel")));
    co_await Idle{};
    click(row);
    co_await Idle{};
    quiescent(s);
    auto replacement = visible();
    s.clearStreams();
    s.stream = binding(false, 21);
    draw(11, false, true);
    check(visible() != replacement, "new stream reused a previous control");
    click(replacement);
    co_await Idle{};
    quiescent(s);
    std::cout << "PASS LIVE-ROWS retained targets, new samples, redaction and stale rows" << std::endl;
}

static fire_and_forget run() {
    try {
        Shell s;
        s.sequence = 100;
        s.ready = s.updateReviewed = true;
        s.rail = Border{};
        s.workspaceFrame = Border{};
        s.rail.Child(s.nav);
        s.scroll.Content(s.body);
        s.workspaceFrame.Child(s.scroll);
        auto layout = s.stack(8, true);
        s.add(layout, s.rail);
        s.add(layout, s.workspaceFrame);
        s.root.Children().Append(layout);
        s.window.Content(s.root);
        s.window.Activate();
        co_await Idle{};
        co_await updates(s);
        co_await editors(s);
        co_await providers(s);
        co_await streams(s);
        co_await selections(s);
        co_await cleanup(s);
        co_await trafficRows(s);
        s.window.Close();
        result = 0;
    } catch (hresult_error const &e) {
        std::cerr << "WinUI failure " << std::hex << e.code().value << ": " << to_string(e.message()) << std::endl;
    } catch (std::exception const &e) {
        std::cerr << "Callback failure: " << e.what() << std::endl;
    }
    Application::Current().Exit();
}

struct TestApp : ApplicationT<TestApp, Markup::IXamlMetadataProvider> {
    XamlTypeInfo::XamlControlsXamlMetaDataProvider provider{};
    Markup::IXamlType GetXamlType(winrt::Windows::UI::Xaml::Interop::TypeName const &type) {
        return provider.GetXamlType(type);
    }
    Markup::IXamlType GetXamlType(hstring const &name) { return provider.GetXamlType(name); }
    com_array<Markup::XmlnsDefinition> GetXmlnsDefinitions() { return provider.GetXmlnsDefinitions(); }
    void OnLaunched(LaunchActivatedEventArgs const &) {
        queue = DispatcherQueue::GetForCurrentThread();
        run();
    }
};
} // namespace desktop::test

int main() {
    try {
        winrt::init_apartment(winrt::apartment_type::single_threaded);
        desktop::Bootstrap bootstrap;
        winrt::Microsoft::UI::Xaml::Application::Start([](auto &&) { winrt::make<desktop::test::TestApp>(); });
        return desktop::test::result;
    } catch (winrt::hresult_error const &e) {
        std::cerr << "XAML startup failure: " << winrt::to_string(e.message()) << std::endl;
        return 1;
    }
}
