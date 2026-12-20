// Native editors preserve the revision captured when the sheet was opened.
// The same Rust transactions validate and apply all changes on both systems.
static TextBox entryField(wstring const &name, wstring const &initial = {}) {
    TextBox field;
    field.Header(box_value(hstring(name)));
    Automation::AutomationProperties::SetName(field, name);
    field.Text(initial);
    return field;
}

static ComboBox chooser(wstring const &name, std::vector<wstring> const &options, int selected) {
    ComboBox field;
    Automation::AutomationProperties::SetName(field, name);
    for (auto const &value : options)
        field.Items().Append(box_value(hstring(value)));
    field.SelectedIndex(selected);
    field.HorizontalAlignment(HorizontalAlignment::Stretch);
    return field;
}

static ScrollViewer formArea(StackPanel const &rows) {
    ScrollViewer box;
    box.Content(rows);
    box.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
    box.MaxHeight(340);
    return box;
}

static unsigned portNumber(wstring const &input, const wchar_t *message) {
    if (input.empty() || input.size() > 5 || input.find_first_not_of(L"0123456789") != wstring::npos)
        throw hresult_invalid_argument(message);
    unsigned result = 0;
    for (auto digit : input)
        result = result * 10 + static_cast<unsigned>(digit - L'0');
    if (!result || result > 65535)
        throw hresult_invalid_argument(message);
    return result;
}

void Shell::saveRuntime(Json const &source, Json const &next) {
    Json args, basis;
    args.Insert(L"settings", next);
    args.Insert(L"revision", source.GetNamedValue(L"revision"));
    for (auto name : {L"in_force", L"saved_ipv6_dns_enabled"})
        basis.Insert(name, source.GetNamedValue(name));
    args.Insert(L"basis", basis);
    mutate(L"write_runtime_settings_snapshot", args);
}

void Shell::networkForm() {
    auto snapshot = runtime;
    if (!snapshot.HasKey(L"settings") || !text(snapshot, L"change_refused").empty()) {
        error(text(snapshot, L"change_refused", tr(L"Service not ready")));
        return;
    }
    auto saved = snapshot.GetNamedObject(L"settings");
    auto lan = object(saved, L"lan_proxy");
    auto rows = stack(10);
    auto access = toggle(tr(L"Allow LAN"), saved.GetNamedBoolean(L"allow_lan"), {}, true);
    auto address = entryField(tr(L"Bind address"), text(lan, L"listen"));
    auto port = entryField(tr(L"LAN port"), text(lan, L"port"));
    wstring cidrs;
    for (auto const &entry : array(lan, L"allowed_source_cidrs")) {
        if (!cidrs.empty())
            cidrs += L", ";
        cidrs += wstring(entry.GetString());
    }
    auto networks = entryField(tr(L"Trusted source ranges"), cidrs);
    auto fields = stack(8);
    add(fields, address);
    add(fields, port);
    add(fields, networks);
    fields.Visibility(access.IsOn() ? Visibility::Visible : Visibility::Collapsed);
    access.Toggled([fields](auto const &sender, auto const &) {
        fields.Visibility(sender.template as<ToggleSwitch>().IsOn() ? Visibility::Visible
                                                                    : Visibility::Collapsed);
    });
    add(rows, access);
    add(rows, fields);
    std::vector<wstring> levels{L"trace", L"debug", L"info", L"warn", L"error", L"fatal", L"silent"};
    auto level = std::find(levels.begin(), levels.end(), text(saved, L"log_level"));
    if (level == levels.end())
        throw hresult_invalid_argument(tr(L"Invalid service response"));
    auto choice = chooser(tr(L"Log level"), levels, static_cast<int>(level - levels.begin()));
    add(rows, label(tr(L"Log level")));
    add(rows, choice);
    present(tr(L"Network settings"), formArea(rows), tr(L"Apply"),
            [this, snapshot, saved, access, address, port, networks, choice, levels] {
                auto next = Json::Parse(saved.Stringify());
                next.Insert(L"log_level", Value::CreateStringValue(levels.at(choice.SelectedIndex())));
                next.Insert(L"allow_lan", Value::CreateBooleanValue(access.IsOn()));
                if (access.IsOn()) {
                    auto lanNext = with(L"listen", address.Text());
                    lanNext.Insert(L"port", Value::CreateNumberValue(
                                                portNumber(wstring(port.Text()), tr(L"Invalid LAN port"))));
                    auto raw = wstring(networks.Text());
                    Array ranges;
                    for (auto i = raw.find_first_not_of(L", \t\r\n"); i != wstring::npos;) {
                        auto end = raw.find_first_of(L", \t\r\n", i);
                        ranges.Append(Value::CreateStringValue(raw.substr(i, end - i)));
                        i = raw.find_first_not_of(L", \t\r\n", end);
                    }
                    lanNext.Insert(L"allowed_source_cidrs", ranges);
                    next.Insert(L"lan_proxy", lanNext);
                } else
                    next.Insert(L"lan_proxy", Value::CreateNullValue());
                saveRuntime(snapshot, next);
            });
}

struct RuleControls {
    ComboBox network{nullptr};
    ComboBox mode{nullptr};
    TextBox ssid{nullptr};
    TextBlock position{nullptr};
    Button moveUp{nullptr};
};

void Shell::automationForm(Json const &snapshot) {
    auto settingsDoc = snapshot.GetNamedObject(L"settings");
    auto rows = stack(10);
    for (auto key : {L"error", L"network_error"}) {
        auto note = text(snapshot, key);
        if (!note.empty()) {
            auto line = label(note, 13, false, true);
            line.TextWrapping(TextWrapping::Wrap);
            add(rows, line);
        }
    }
    auto savedKeys = settingsDoc.GetNamedArray(L"shortcuts");
    std::vector<std::pair<wstring, TextBox>> bindings;
    for (auto [code, title] : {std::pair{L"show_dashboard", tr(L"Show dashboard")},
                               std::pair{L"toggle_core", tr(L"Start / stop core")},
                               std::pair{L"toggle_system_proxy", tr(L"Toggle System Proxy")},
                               std::pair{L"toggle_tunnel", tr(L"Toggle TUN")}}) {
        wstring value;
        for (auto const &entry : savedKeys) {
            auto binding = entry.GetObject();
            if (text(binding, L"action") == code)
                value = binding.GetNamedString(L"shortcut");
        }
        auto inputKey = entryField(title, value);
        inputKey.PlaceholderText(L"Control+Shift+P");
        add(rows, inputKey);
        bindings.emplace_back(code, inputKey);
    }
    auto active = toggle(tr(L"Automatic network switching"),
                         settingsDoc.GetNamedBoolean(L"network_enabled"), {}, true);
    add(rows, active);
    auto hint = label(tr(L"First match wins. Leave unused rows empty."), 13, false, true);
    hint.TextWrapping(TextWrapping::Wrap);
    add(rows, hint);
    auto savedRules = settingsDoc.GetNamedArray(L"network_rules");
    if (savedRules.Size() > 16)
        throw hresult_invalid_argument(tr(L"Invalid service response"));
    std::vector<wstring> kinds{L"", L"wifi", L"wired", L"ssid"};
    std::vector<wstring> modes{L"off", L"local_proxy", L"system_proxy", L"tunnel", L"tunnel_system_proxy"};
    auto controls = std::make_shared<std::vector<RuleControls>>();
    auto ruleList = stack(8);
    auto insert = [this, controls, ruleList, kinds, modes](Json const &rule) {
        if (controls->size() >= 16)
            throw hresult_invalid_argument(tr(L"Maximum 16 rules"));
        auto match = object(rule, L"network");
        auto kind = std::find(kinds.begin(), kinds.end(), text(match, L"type"));
        auto mode = std::find(modes.begin(), modes.end(), text(rule, L"mode", L"local_proxy"));
        if (kind == kinds.end() || mode == modes.end())
            throw hresult_invalid_argument(tr(L"Invalid service response"));
        auto networks =
            chooser(tr(L"Network"), {tr(L"Unused"), tr(L"Any Wi-Fi"), tr(L"Wired"), tr(L"Named Wi-Fi")},
                    static_cast<int>(kind - kinds.begin()));
        auto action = chooser(tr(L"Engine"),
                              {tr(L"Stop core"), tr(L"Local proxy"), tr(L"System Proxy"), tr(L"TUN Mode"),
                               tr(L"TUN + System Proxy")},
                              static_cast<int>(mode - modes.begin()));
        auto ssid = entryField(tr(L"Exact Wi-Fi name"), text(match, L"name"));
        networks.Width(170);
        action.Width(218);
        auto changed = [action, ssid](int index) {
            ssid.Visibility(index == 3 ? Visibility::Visible : Visibility::Collapsed);
            action.IsEnabled(index > 0);
        };
        changed(networks.SelectedIndex());
        networks.SelectionChanged([changed](auto const &sender, auto const &) {
            changed(sender.template as<ComboBox>().SelectedIndex());
        });
        auto position = label(to_wstring(controls->size() + 1), 14, true);
        // Reorder whole rows. Draft text, the selected mode and the visible
        // network kind must move together. The sheet owns the row collection.
        auto change = [weakRows = std::weak_ptr(controls), weakList = winrt::make_weak(ruleList),
                       position](bool remove) {
            auto items = weakRows.lock();
            auto list = weakList.get();
            if (!items || !list)
                return;
            auto it = std::find_if(items->begin(), items->end(),
                                   [&](auto const &item) { return item.position == position; });
            if (it == items->end() || (!remove && it == items->begin()))
                return;
            auto index = static_cast<uint32_t>(it - items->begin());
            auto children = list.Children();
            auto row = children.GetAt(index);
            children.RemoveAt(index);
            if (remove) {
                items->erase(it);
            } else {
                children.InsertAt(index - 1, row);
                std::iter_swap(it, it - 1);
            }
            for (size_t i = 0; i < items->size(); ++i) {
                auto const &entry = items->at(i);
                entry.position.Text(to_hstring(i + 1));
                entry.moveUp.IsEnabled(i != 0);
            }
        };
        auto upRule = button(tr(L"Move up"), [change] { change(false); });
        upRule.IsEnabled(!controls->empty());
        auto line = stack(8, true);
        add(line, position);
        add(line, networks);
        add(line, action);
        auto edits = stack(8, true);
        add(edits, upRule);
        add(edits, button(tr(L"Remove rule"), [change] { change(true); }));
        auto entry = stack(5);
        add(entry, line);
        add(entry, ssid);
        add(entry, edits);
        add(ruleList, entry);
        controls->push_back({networks, action, ssid, position, upRule});
    };
    for (auto const &rule : savedRules)
        insert(rule.GetObject());
    add(rows, ruleList);
    add(rows, button(tr(L"Add network rule"), [insert] { insert(Json{}); }));
    present(tr(L"Shortcuts & network rules"), formArea(rows), tr(L"Apply"),
            [this, snapshot, bindings, controls, active, kinds, modes] {
                Json next, args;
                Array shortcuts, ordered;
                for (auto const &[code, inputKey] : bindings) {
                    auto key = wstring(inputKey.Text());
                    auto from = key.find_first_not_of(L" \t\r\n");
                    if (from == wstring::npos)
                        continue;
                    auto binding = with(L"action", code);
                    binding.Insert(L"shortcut", Value::CreateStringValue(key.substr(
                                                    from, key.find_last_not_of(L" \t\r\n") - from + 1)));
                    shortcuts.Append(binding);
                }
                for (auto const &row : *controls) {
                    auto kind = kinds.at(row.network.SelectedIndex());
                    if (kind.empty())
                        continue;
                    auto match = with(L"type", kind);
                    if (kind == L"ssid")
                        match.Insert(L"name", Value::CreateStringValue(row.ssid.Text()));
                    auto rule = with(L"mode", modes.at(row.mode.SelectedIndex()));
                    rule.Insert(L"network", match);
                    ordered.Append(rule);
                }
                next.Insert(L"network_enabled", Value::CreateBooleanValue(active.IsOn()));
                next.Insert(L"shortcuts", shortcuts);
                next.Insert(L"network_rules", ordered);
                args.Insert(L"revision", snapshot.GetNamedValue(L"revision"));
                args.Insert(L"settings", next);
                call(L"write_automation_settings", args, [this](auto const &data) {
                    auto detail = text(data.GetObject(), L"error");
                    if (!detail.empty())
                        error(detail);
                    else
                        refresh();
                });
            });
}
