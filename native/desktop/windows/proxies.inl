// Retain one group and one page of XAML controls. The other nodes remain
// in the controller snapshot, never as thousands of off-screen buttons.
wstring Shell::activeProfile() const {
    for (auto const &entry : array(profiles, L"profiles")) {
        auto item = entry.GetObject();
        if (flag(item, L"active"))
            return text(item, L"id");
    }
    return {};
}

// A controller can list its synthetic GLOBAL fallback before the actual
// selector. Respect an explicit picker choice, including a read-only group.
uint32_t Shell::groupIndex(Array const &groups) const {
    std::optional<uint32_t> firstSelector;
    for (uint32_t i = 0; i < groups.Size(); ++i) {
        auto item = groups.GetAt(i).GetObject();
        if (!proxyGroup.empty() && text(item, L"name") == proxyGroup)
            return i;
        if (!firstSelector && _wcsicmp(text(item, L"kind").c_str(), L"selector") == 0)
            firstSelector = i;
    }
    return firstSelector.value_or(0);
}

void Shell::proxyPage(wstring const &profile) {
    if (editing)
        add(body, label(tr(L"Applying selection…")));
    auto groups = array(object(controller, L"proxies"), L"groups");
    if (!groups.Size()) {
        add(body, label(tr(L"No proxy groups")));
        return;
    }
    ComboBox picker;
    auto selected = static_cast<int32_t>(groupIndex(groups));
    for (auto const &value : groups) {
        auto name = value.GetObject().GetNamedString(L"name");
        picker.Items().Append(box_value(name));
    }
    picker.SelectedIndex(selected);
    picker.MaxWidth(225);
    picker.SelectionChanged([this](auto const &sender, auto const &) {
        auto choice = sender.template as<ComboBox>();
        if (choice.SelectedIndex() < 0)
            return;
        proxyGroup = unbox_value<hstring>(choice.SelectedItem());
        firstRow = 0;
        query.clear();
        render();
    });
    auto group = groups.GetAt(static_cast<uint32_t>(selected)).GetObject();
    auto name = text(group, L"name");
    auto current = text(group, L"now");
    auto options = array(group, L"options");
    auto header = stack(8, true);
    add(header, picker);
    add(header, button(testingLatency ? tr(L"Cancel latency test") : tr(L"Test latency"), [this, options] {
            if (testingLatency)
                stopLatency = true;
            else
                testLatency(options);
        }));
    add(header, button(tr(L"Scroll to selected proxy"), [this, current, options, name] {
            for (uint32_t i = 0; i < options.Size(); ++i) {
                if (options.GetStringAt(i) == current) {
                    query.clear();
                    groupTimeouts[name] = false;
                    showNodes = true;
                    firstRow = (i / batchSize) * batchSize;
                    scroll.ChangeView(nullptr, box_value(0.).as<IReference<double>>(), nullptr, true);
                    render();
                    return;
                }
            }
            error(tr(L"No selected proxy to scroll to"));
        }));
    add(body, header);
    auto filter = groupTimeouts.find(name);
    bool hide = filter == groupTimeouts.end() ? hideTimeouts : filter->second;
    auto filters = stack(10, true);
    add(filters, toggle(
                     tr(L"Hide timeout"), hide,
                     [this, name](bool on) {
                         groupTimeouts[name] = on;
                         firstRow = 0;
                         render();
                     },
                     true));
    add(filters, toggle(
                     tr(L"Show node list"), showNodes,
                     [this](bool on) {
                         showNodes = on;
                         render();
                     },
                     true));
    if (stream.HasKey(L"stream_id")) {
        Json args;
        args.Insert(L"expected", stream);
        add(filters, button(tr(L"Break connections"), [this, args] {
                confirm(tr(L"Close all connections?"),
                        [this, args] { mutate(L"close_all_connections", args); });
            }));
    }
    add(body, filters);
    if (!showNodes)
        return;
    std::vector<wstring> visible;
    for (auto const &value : options) {
        auto option = wstring(value.GetString());
        if (!matches(option))
            continue;
        auto result = latencies.find(option);
        if (hide && result != latencies.end() && result->second == L"timeout")
            continue;
        visible.push_back(std::move(option));
    }
    paginate(visible.size());
    auto rows = stack();
    for (size_t i = firstRow; i < std::min(visible.size(), firstRow + batchSize); ++i) {
        auto const &option = visible[i];
        auto args = with(L"group", name);
        args.Insert(L"proxy", Value::CreateStringValue(option));
        if (!profile.empty())
            args.Insert(L"profile_id", Value::CreateStringValue(profile));
        auto result = latencies.find(option);
        wstring delay = result == latencies.end() ? wstring(tr(L"Untested")) : result->second;
        if (delay == L"timeout")
            delay = tr(L"Timeout");
        auto control = choiceButton(
            option + L"     " + delay, [this, args] { mutate(L"select_proxy", args); }, current == option);
        control.IsEnabled(canSwitch() && _wcsicmp(text(group, L"kind").c_str(), L"selector") == 0);
        add(rows, control);
    }
    add(body, panel(rows));
}

void Shell::testLatency(Array const &options) {
    std::set<wstring> seen;
    latencyNames.clear();
    for (auto const &value : options) {
        auto name = wstring(value.GetString());
        if (!_wcsicmp(name.c_str(), L"DIRECT") || !_wcsicmp(name.c_str(), L"REJECT") ||
            !_wcsicmp(name.c_str(), L"REJECT-DROP") || !_wcsicmp(name.c_str(), L"PASS") ||
            !_wcsicmp(name.c_str(), L"COMPATIBLE") || !seen.insert(name).second)
            continue;
        latencyNames.push_back(name);
        latencies.erase(name);
    }
    if (latencyNames.empty()) {
        error(tr(L"No proxy nodes available for delay test"));
        return;
    }
    latencyGeneration = networkGeneration;
    latencyProfile = activeProfile();
    latencyLimit = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    testingLatency = true;
    showNodes = true;
    stopLatency = false;
    std::reverse(latencyNames.begin(), latencyNames.end());
    render();
    latencyBatch();
}

void Shell::stopTesting() {
    testingLatency = false;
    latencyNames.clear();
    if (page == 1)
        render();
}

void Shell::latencyBatch() {
    if (latencyNames.empty()) {
        stopTesting();
        return;
    }
    if (std::chrono::steady_clock::now() >= latencyLimit) {
        stopTesting();
        error(tr(L"Latency test time limit reached"));
        return;
    }
    Array batch;
    while (!latencyNames.empty() && batch.Size() < 32) {
        batch.Append(Value::CreateStringValue(latencyNames.back()));
        latencyNames.pop_back();
    }
    Json args;
    args.Insert(L"proxies", batch);
    args.Insert(L"concurrency", Value::CreateNumberValue(batch.Size()));
    if (!latencyProfile.empty())
        args.Insert(L"profile_id", Value::CreateStringValue(latencyProfile));
    call(
        L"test_proxy_delays", args,
        [this, batch](auto const &data) {
            if (stopLatency || latencyGeneration != networkGeneration ||
                latencyProfile != activeProfile()) {
                stopTesting();
                if (page == 1)
                    error(tr(L"Latency test cancelled."));
                return;
            }
            try {
                std::set<wstring> expected;
                for (auto const &item : batch)
                    expected.emplace(item.GetString());
                std::map<wstring, wstring> results;
                for (auto const &entry : data.GetArray()) {
                    auto result = entry.GetObject();
                    auto node = text(result, L"name");
                    if (!expected.erase(node))
                        throw hresult_invalid_argument(tr(L"Invalid service response"));
                    auto delay = field(result, L"delay");
                    results[node] = delay.ValueType() == Kind::Number && delay.GetNumber() > 0
                                        ? text(result, L"delay") + L" ms"
                                        : text(result, L"error_kind", tr(L"Probe failed"));
                }
                if (!expected.empty())
                    throw hresult_invalid_argument(tr(L"Invalid service response"));
                latencies.merge(results);
            } catch (...) {
                stopTesting();
                throw;
            }
            if (!latencyNames.empty())
                render();
            latencyBatch();
        },
        [this] { stopTesting(); });
}
