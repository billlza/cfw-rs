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
                error(tr(L"Network changed"));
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
                                error(tr(L"Network changed"));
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
        return reveal ? text(v, key) : tr(L"Hidden");
    };
    if (probeResult.HasKey(L"resolvers")) {
        add(rows,
            label(wstring(tr(L"Lookup failures")) + L"   " + text(probeResult, L"lookup_failures", L"—"),
                  15, true));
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
            row.Insert(L"now",
                       saved.HasKey(tag) ? field(saved, hstring(tag)) : field(outbound, L"default"));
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
        info(tr(L"Credentials"), tr(L"No credentials required"));
        return;
    }
    auto fields = stack();
    std::vector<PasswordBox> inputs;
    for (auto const &item : entries) {
        auto row = item.GetObject(), reference = object(row, L"reference");
        add(fields, label(text(reference, L"id") + L"   " + text(reference, L"kind") +
                          (flag(row, L"present") ? tr(L"Saved") : tr(L"Unconfigured"))));
        PasswordBox box;
        box.PasswordRevealMode(PasswordRevealMode::Hidden);
        inputs.push_back(box);
        add(fields, box);
    }
    ScrollViewer scrollBox;
    scrollBox.Content(fields);
    scrollBox.MaxHeight(360);
    auto clear = [inputs] {
        for (auto const &box : inputs)
            box.Password(L"");
    };
    present(
        tr(L"Leave fields blank to keep credentials"), scrollBox, tr(L"Save"),
        [this, id, entries, inputs, clear] {
            Array updates;
            for (uint32_t i = 0; i < entries.Size(); i++) {
                if (inputs.at(i).Password().empty())
                    continue;
                auto entry = with(L"secret", inputs.at(i).Password());
                entry.Insert(L"reference", field(entries.GetAt(i).GetObject(), L"reference"));
                updates.Append(entry);
            }
            if (!updates.Size())
                throw hresult_invalid_argument(tr(L"Secret"));
            auto args = with(L"profile_id", id);
            args.Insert(L"credentials", updates);
            mutate(L"provision_profile_credentials", args);
            clear();
        },
        clear);
}
// The QR is rendered by Rust from the subscription URL. Keep the generated
// vector in memory and detach the stream before decoding it on the UI thread.
fire_and_forget Shell::showCode(Shell *requestor, hstring svg) {
    using namespace winrt::Windows::Storage::Streams;
    try {
        InMemoryRandomAccessStream bytes;
        DataWriter writer(bytes);
        const auto length = writer.WriteString(svg);
        if (length == 0 || co_await writer.StoreAsync() != length)
            throw hresult_error(E_FAIL);
        writer.DetachStream();
        bytes.Seek(0);
        Media::Imaging::SvgImageSource source;
        source.RasterizePixelHeight(660);
        source.RasterizePixelWidth(660);
        auto status = co_await source.SetSourceAsync(bytes);
        if (status != Media::Imaging::SvgImageSourceLoadStatus::Success)
            throw hresult_error(E_FAIL);
        if (owner != requestor || owner->page != 2)
            co_return;
        Image code;
        code.Width(330);
        code.Height(330);
        code.Source(source);
        auto group = stack();
        add(group, code);
        add(group, owner->label(owner->tr(L"Keep this subscription code private."), 13, false, true));
        owner->present(owner->tr(L"Subscription QR code"), group);
    } catch (hresult_error const &e) {
        if (owner == requestor)
            owner->error(wstring(owner->tr(L"Cannot display this QR code")) + L" · " +
                         wstring(e.message()));
    }
}
void Shell::profileActions(StackPanel const &rows, Json const &p) {
    auto actions = stack(8, true);
    auto name = text(p, L"name"), id = text(p, L"id");
    auto args = with(L"id", id);
    add(actions, button(tr(L"Credentials"), [this, args, id] {
            call(L"profile_credential_presence", args,
                 [this, id](auto const &value) { credentials(id, value.GetArray()); });
        }));
    add(actions, button(tr(L"Copy"), [this, args, name] {
            input(tr(L"Copy profile"), name + (L" " + wstring(tr(L"Copy"))), [this, args](wstring value) {
                GUID uuid{};
                check_hresult(CoCreateGuid(&uuid));
                auto out = with(L"name", value);
                out.Insert(L"id", field(args, L"id"));
                out.Insert(L"copy_id", Value::CreateStringValue(to_hstring(winrt::guid(uuid))));
                mutate(L"copy_profile", out);
            });
        }));
    add(actions, button(tr(L"Rename"), [this, args, name] {
            input(tr(L"Name"), name, [this, args](wstring title) {
                auto out = with(L"name", title);
                out.Insert(L"id", field(args, L"id"));
                mutate(L"update_profile_info", out);
            });
        }));
    if (text(p, L"source_kind") == L"subscription") {
        add(actions, button(tr(L"Subscription QR code"), [this, args] {
                call(L"profile_qrcode_svg", args, [this](auto const &value) {
                    showCode(this, value.GetObject().GetNamedString(L"svg"));
                });
            }));
        add(actions, button(tr(L"Change subscription URL"), [this, args, name] {
                call(L"read_profile_source_url", args, [this, args, name](auto const &value) {
                    input(tr(L"Subscription URL"), wstring(value.GetString()),
                          [this, args, name](wstring url) {
                              auto out = with(L"name", name);
                              out.Insert(L"id", field(args, L"id"));
                              out.Insert(L"url", Value::CreateStringValue(url));
                              mutate(L"update_profile_info", out);
                          });
                });
            }));
    }
    if (flag(p, L"active"))
        add(actions, button(tr(L"Reapply"), [this] { mutate(L"apply_active_profile"); }));
    add(rows, actions);
}
void Shell::updateControls(StackPanel const &row) {
    add(row, button(
                 tr(L"Check for Updates"),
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
        add(row, label(tr(L"Up to date")));
        return;
    }
    auto version = text(update, L"version");
    if (version.empty()) {
        error(tr(L"Missing update version"));
        return;
    }
    auto args = with(L"expected_version", version);
    add(row, label(wstring(tr(L"Update available")) + L"   " + version, 16, true));
    auto notes = label(text(update, L"notes"));
    notes.TextWrapping(TextWrapping::Wrap);
    add(row, notes);
    add(row, button(tr(L"Release page"), [this, args] { call(L"open_available_update", args); }));
    if (flag(object(update, L"install"), L"supported")) {
        add(row, button(tr(L"Download and verify"), [this, args, version] {
                call(L"prepare_update_install", args, [this, args, version](auto const &data) {
                    if (text(data.GetObject(), L"version") != version) {
                        error(tr(L"Version changed"));
                        return;
                    }
                    present(
                        version + L" · " + tr(L"Install and restart?"), nullptr, tr(L"Install and restart"),
                        [this, args] { call(L"commit_update_install", args); },
                        [this] { call(L"cancel_update_install"); });
                });
            }));
        add(row, button(tr(L"Cancel download"), [this] { call(L"cancel_update_install"); }));
    } else
        add(row, label(text(object(update, L"install"), L"code", tr(L"In-app update unavailable")), 13,
                       false, true));
}

// Bound the number of XAML controls irrespective of traffic volume. Search
// still examines the entire locally available stream, before pagination.
void Shell::paginate(size_t total) {
    if (firstRow >= total)
        firstRow = 0;
    if (total <= batchSize)
        return;
    auto controls = stack(12, true);
    auto step = [this](size_t to) {
        firstRow = to;
        selection.clear();
        if (page == 5 && stream.HasKey(L"stream_id")) {
            Json args;
            args.Insert(L"expected", stream);
            call(L"inspect_connection", args);
        }
        scroll.ChangeView(nullptr, box_value(0.).as<IReference<double>>(), nullptr, true);
        render();
    };
    auto back = button(L"‹", [this, step] {
        if (firstRow >= batchSize)
            step(firstRow - batchSize);
    });
    auto forward = button(L"›", [this, step, total] {
        if (firstRow + batchSize < total)
            step(firstRow + batchSize);
    });
    back.IsEnabled(firstRow != 0);
    forward.IsEnabled(firstRow + batchSize < total);
    add(controls, back);
    add(controls,
        label(std::format(L"{}–{} / {}", firstRow + 1, std::min(firstRow + batchSize, total), total)));
    add(controls, forward);
    add(body, controls);
}

void Shell::subscriptionInterval(StackPanel const &items) {
    auto control = button(tr(L"Auto update"), [this] {
        auto choices = stack(10);
        for (auto [code, caption] :
             {std::pair{L"off", tr(L"off")}, std::pair{L"six_hours", tr(L"six_hours")},
              std::pair{L"twelve_hours", tr(L"twelve_hours")}, std::pair{L"daily", tr(L"daily")},
              std::pair{L"weekly", tr(L"weekly")}}) {
            add(choices, button(
                             caption,
                             [this, code] {
                                 mutate(L"set_subscription_update_interval", with(L"interval", code));
                                 dismissSheet();
                             },
                             text(subscriptions, L"interval") == code));
        }
        present(tr(L"Auto update"), choices);
    });
    control.IsEnabled(ready && subscriptions.HasKey(L"interval"));
    add(items, control);
}
void Shell::editRuntime(hstring const &key) {
    // Keep the exact revision the editor opened against, even if a refresh
    // arrives before the user submits.
    auto sourceSnapshot = runtime;
    auto settingsKey = key == L"mixed_port" ? hstring(L"preferred_mixed_port") : key;
    input(key == L"mixed_port" ? tr(L"Port") : L"TUN MTU",
          text(object(sourceSnapshot, L"settings"), settingsKey),
          [this, sourceSnapshot, settingsKey](wstring const &value) {
              auto next = Json::Parse(object(sourceSnapshot, L"settings").Stringify());
              if (value.empty() && settingsKey == L"preferred_mixed_port")
                  next.Insert(settingsKey, Value::CreateNullValue());
              else {
                  if (value.empty() || value.size() > 5 ||
                      value.find_first_not_of(L"0123456789") != wstring::npos)
                      throw hresult_invalid_argument(tr(L"Invalid port or MTU"));
                  unsigned number = 0;
                  for (auto c : value)
                      number = 10 * number + static_cast<unsigned>(c - L'0');
                  if (number == 0 || number > 65535)
                      throw hresult_invalid_argument(tr(L"Invalid port or MTU"));
                  next.Insert(settingsKey, Value::CreateNumberValue(number));
              }
              Json args, basis;
              args.Insert(L"settings", next);
              args.Insert(L"revision", field(sourceSnapshot, L"revision"));
              for (auto name : {L"in_force", L"saved_ipv6_dns_enabled"})
                  basis.Insert(name, field(sourceSnapshot, name));
              args.Insert(L"basis", basis);
              mutate(L"write_runtime_settings_snapshot", args);
          });
}

void Shell::settingsRepair() {
    call(L"read_unreadable_settings", Json{}, [this](IJsonValue const &value) {
        auto files = value.GetArray();
        if (!files.Size()) {
            info(tr(L"Check settings files"), tr(L"No unreadable settings"));
            return;
        }
        auto rows = stack(12);
        for (auto const &item : files) {
            auto entry = item.GetObject();
            auto file = text(entry, L"file");
            auto reason = label(file + L" · " + text(entry, L"reason"));
            reason.TextWrapping(TextWrapping::Wrap);
            add(rows, reason);
            if (flag(entry, L"replaceable")) {
                add(rows, button(tr(L"Restore defaults"), [this, file] {
                        dismissSheet();
                        confirm(file + L" · " + tr(L"Keep a copy and reset this file?"), [this, file] {
                            call(L"replace_unreadable_settings", with(L"file", file),
                                 [this, file](IJsonValue const &data) {
                                     auto result = data.GetObject();
                                     if (text(result, L"file") != file ||
                                         text(result, L"kept_as").empty()) {
                                         error(tr(L"Invalid response ID"));
                                         return;
                                     }
                                     info(tr(L"Backup"), text(result, L"kept_as"));
                                     refresh();
                                 });
                        });
                    }));
            }
        }
        ScrollViewer view;
        view.Content(rows);
        view.MaxHeight(380);
        present(tr(L"Check settings files"), view);
    });
}
