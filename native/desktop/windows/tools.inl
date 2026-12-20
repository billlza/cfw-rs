// All interactions here keep the Rust command boundary and its identity checks.
void Shell::checkedProbe(wstring const &command, Json const &args) {
    auto generation = networkGeneration;
    auto failed = [this] {
        checking = false;
        render();
    };
    probeResult = Json{};
    call(
        L"connection_network_revision", Json{},
        [this, command, args, generation, failed](IJsonValue const &first) {
            auto baseline = first.GetNumber();
            if (generation != networkGeneration) {
                failed();
                error(L"网络已改变，请重新检测");
                return;
            }
            call(
                command, args,
                [this, command, generation, baseline, failed](IJsonValue const &value) {
                    call(
                        L"connection_network_revision", Json{},
                        [this, command, generation, baseline, value](IJsonValue const &after) {
                            checking = false;
                            if (generation != networkGeneration || baseline != after.GetNumber()) {
                                invalidate();
                                error(L"网络已改变，请重新检测");
                            } else {
                                if (command == L"connection_diagnostics") {
                                    report = value.GetObject();
                                    stale = false;
                                } else
                                    probeResult = value.GetObject();
                                revision = baseline;
                            }
                            render();
                        },
                        failed);
                },
                failed);
        },
        failed);
}
void Shell::showProbe() {
    if (!probeResult.Size())
        return;
    auto rows = stack(10);
    auto display = [this](Json const &v, hstring const &key) {
        if (!v.HasKey(key))
            return text(v, L"reason", L"—");
        return reveal ? text(v, key) : L"已隐藏"s;
    };
    if (probeResult.HasKey(L"resolvers")) {
        add(rows, label(L"DNS    ·    查询失败 " + text(probeResult, L"lookup_failures", L"—"), 15, true));
        for (auto const &v : array(probeResult, L"resolvers")) {
            auto r = v.GetObject();
            add(rows, label(display(r, L"ip") + L"    " + text(r, L"country") + L"    " + text(r, L"asn")));
        }
    } else if (probeResult.HasKey(L"ipv4")) {
        for (auto family : {L"ipv4", L"ipv6"})
            add(rows, label(wstring(family) + L"   " + display(object(probeResult, family), L"value")));
    } else {
        add(rows, label(L"IPQuery    " + display(probeResult, L"ip"), 15, true));
        for (auto key : {L"country", L"region", L"city", L"company", L"isp", L"asn", L"timezone"}) {
            auto value = text(probeResult, key);
            if (!value.empty())
                add(rows, label(wstring(key) + L"   " + value));
        }
        auto risk = object(probeResult, L"risk");
        if (risk.Size())
            add(rows, label(wstring(risk.Stringify()), 13, false, true));
    }
    add(body, panel(rows));
}
void Shell::savedGroups(wstring const &id) {
    auto generation = networkGeneration;
    call(L"read_profile_text", with(L"id", id), [this, generation, id](IJsonValue const &value) {
        if (connected || generation != networkGeneration)
            return;
        bool active = false;
        for (auto const &item : array(profiles, L"profiles")) {
            auto p = item.GetObject();
            if (flag(p, L"active") && text(p, L"id") == id)
                active = true;
        }
        if (!active)
            return;
        auto doc = value.GetObject(), saved = object(doc, L"proxy_selections");
        auto source = Json::Parse(text(doc, L"body"));
        Json proxies;
        Array groups;
        auto append = [&groups, &saved](Json const &outbound, hstring const &options, wstring const &kind) {
            auto tag = text(outbound, L"tag");
            if (tag.empty() || !outbound.HasKey(options))
                return;
            auto row = with(L"name", tag);
            row.Insert(L"kind", Value::CreateStringValue(kind));
            row.Insert(L"options", array(outbound, options));
            row.Insert(L"now", saved.HasKey(tag) ? field(saved, hstring(tag)) : field(outbound, L"default"));
            groups.Append(row);
        };
        append(object(doc, L"app_selector"), L"members", L"selector");
        for (auto const &v : array(source, L"outbounds"))
            append(v.GetObject(), L"outbounds", text(v.GetObject(), L"type"));
        proxies.Insert(L"groups", groups);
        controller = Json{};
        controller.Insert(L"proxies", proxies);
        rules = object(source, L"route");
        render();
    });
}
void Shell::credentials(wstring const &id, Array const &entries) {
    if (!entries.Size()) {
        info(L"凭据", L"此配置没有需要填写的凭据");
        return;
    }
    auto fields = stack();
    std::vector<PasswordBox> inputs;
    for (auto const &item : entries) {
        auto row = item.GetObject(), reference = object(row, L"reference");
        add(fields, label(text(reference, L"id") + L"   " + text(reference, L"kind") +
                          (flag(row, L"present") ? L"   ·   已保存" : L"   ·   未配置")));
        PasswordBox box;
        box.PasswordRevealMode(PasswordRevealMode::Hidden);
        inputs.push_back(box);
        add(fields, box);
    }
    ContentDialog dialog;
    dialog.XamlRoot(root.XamlRoot());
    dialog.Title(box_value(L"凭据 · 留空则不修改"));
    ScrollViewer scrollBox;
    scrollBox.Content(fields);
    scrollBox.MaxHeight(360);
    dialog.Content(scrollBox);
    dialog.PrimaryButtonText(L"保存");
    dialog.CloseButtonText(L"取消");
    dialog.PrimaryButtonClick(
        [this, id, entries, inputs](auto &&, ContentDialogButtonClickEventArgs const &ev) {
            Array updates;
            for (uint32_t i = 0; i < entries.Size(); i++) {
                if (inputs.at(i).Password().empty())
                    continue;
                auto entry = with(L"secret", inputs.at(i).Password());
                entry.Insert(L"reference", field(entries.GetAt(i).GetObject(), L"reference"));
                updates.Append(entry);
            }
            if (!updates.Size()) {
                ev.Cancel(true);
                return;
            }
            auto args = with(L"profile_id", id);
            args.Insert(L"credentials", updates);
            mutate(L"provision_profile_credentials", args);
        });
    dialog.Closed([inputs](auto &&, auto &&) {
        for (auto const &box : inputs)
            box.Password(L"");
    });
    dialog.ShowAsync();
}
void Shell::profileActions(StackPanel const &rows, Json const &p) {
    auto actions = stack(8, true);
    auto name = text(p, L"name"), id = text(p, L"id");
    auto args = with(L"id", id);
    add(actions, button(L"凭据", [this, args, id] {
            call(L"profile_credential_presence", args,
                 [this, id](auto const &value) { credentials(id, value.GetArray()); });
        }));
    add(actions, button(L"复制", [this, args, name] {
            input(L"复制配置", name + L" 副本", [this, args](wstring value) {
                GUID uuid{};
                check_hresult(CoCreateGuid(&uuid));
                auto out = with(L"name", value);
                out.Insert(L"id", field(args, L"id"));
                out.Insert(L"copy_id", Value::CreateStringValue(to_hstring(winrt::guid(uuid))));
                mutate(L"copy_profile", out);
            });
        }));
    add(actions, button(L"重命名", [this, args, name] {
            input(L"名称", name, [this, args](wstring title) {
                auto out = with(L"name", title);
                out.Insert(L"id", field(args, L"id"));
                mutate(L"update_profile_info", out);
            });
        }));
    if (text(p, L"source_kind") == L"subscription") {
        add(actions, button(L"修改订阅地址", [this, args, name] {
                call(L"read_profile_source_url", args, [this, args, name](auto const &value) {
                    input(L"订阅地址", wstring(value.GetString()), [this, args, name](wstring url) {
                        auto out = with(L"name", name);
                        out.Insert(L"id", field(args, L"id"));
                        out.Insert(L"url", Value::CreateStringValue(url));
                        mutate(L"update_profile_info", out);
                    });
                });
            }));
    }
    if (flag(p, L"active"))
        add(actions, button(L"重新应用", [this] { mutate(L"apply_active_profile"); }));
    add(rows, actions);
}
void Shell::updateControls(StackPanel const &row) {
    add(row, button(
                 L"检查更新",
                 [this] {
                     call(L"check_for_updates", Json{}, [this](auto const &value) {
                         update = value.GetObject();
                         render();
                     });
                 },
                 true));
    if (!update.HasKey(L"available"))
        return;
    if (!flag(update, L"available")) {
        add(row, label(L"当前已是最新版本"));
        return;
    }
    auto version = text(update, L"version");
    if (version.empty()) {
        error(L"更新缺少版本号");
        return;
    }
    auto args = with(L"expected_version", version);
    add(row, label(L"发现新版本   " + version, 16, true));
    auto notes = label(text(update, L"notes"));
    notes.TextWrapping(TextWrapping::Wrap);
    add(row, notes);
    add(row, button(L"打开发布页", [this, args] { call(L"open_available_update", args); }));
    if (flag(object(update, L"install"), L"supported")) {
        add(row, button(L"下载并验证", [this, args, version] {
                call(L"prepare_update_install", args, [this, args, version](auto const &data) {
                    if (text(data.GetObject(), L"version") != version) {
                        error(L"更新版本已改变");
                        return;
                    }
                    ContentDialog dialog;
                    dialog.XamlRoot(root.XamlRoot());
                    dialog.Title(box_value(hstring(L"安装 " + version + L" 并重新启动？")));
                    dialog.PrimaryButtonText(L"安装并重新启动");
                    dialog.CloseButtonText(L"取消");
                    dialog.Closed([this, args](auto &&, ContentDialogClosedEventArgs const &result) {
                        if (result.Result() == ContentDialogResult::Primary)
                            call(L"commit_update_install", args);
                        else
                            call(L"cancel_update_install");
                    });
                    dialog.ShowAsync();
                });
            }));
        add(row, button(L"取消下载", [this] { call(L"cancel_update_install"); }));
    } else
        add(row,
            label(text(object(update, L"install"), L"code", L"当前安装不支持应用内更新"), 13, false, true));
}
