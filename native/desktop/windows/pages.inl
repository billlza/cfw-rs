// Native controls. Imported inside the desktop namespace.
static constexpr auto navigationKey = L"Software\\Clash for Windows\\Desktop";
static DWORD restorePage() {
    DWORD value{}, size = sizeof(value);
    auto result = RegGetValueW(HKEY_CURRENT_USER, navigationKey, L"Navigation", RRF_RT_REG_DWORD, nullptr,
                               &value, &size);
    if (result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND)
        return 0;
    if (result != ERROR_SUCCESS)
        throw_hresult(HRESULT_FROM_WIN32(result));
    if ((value & 15) > 8 || value > 63)
        throw_hresult(E_INVALIDARG);
    return value;
}
void Shell::shortcuts() {
    using winrt::Windows::System::VirtualKey;
    using winrt::Windows::System::VirtualKeyModifiers;
    auto bind = [this](VirtualKey key, Action command, bool shift = false) {
        Input::KeyboardAccelerator shortcut;
        shortcut.Key(key);
        shortcut.Modifiers(shift ? (VirtualKeyModifiers::Control | VirtualKeyModifiers::Shift)
                                 : VirtualKeyModifiers::Control);
        shortcut.Invoked(
            [this, command](auto const &, Input::KeyboardAcceleratorInvokedEventArgs const &args) {
                if (root.Children().Size() != 1)
                    return;
                try {
                    auto focused = Input::FocusManager::GetFocusedElement(root.XamlRoot());
                    if (focused && (focused.try_as<TextBox>() || focused.try_as<PasswordBox>() ||
                                    focused.try_as<ComboBox>()))
                        return;
                    args.Handled(true);
                    command();
                } catch (hresult_error const &e) {
                    error(e.message());
                } catch (std::exception const &e) {
                    error(to_hstring(e.what()));
                }
            });
        root.KeyboardAccelerators().Append(shortcut);
    };
    bind(VirtualKey::Number1, [this] { navigate(0); });
    bind(VirtualKey::Number2, [this] { navigate(1); });
    bind(VirtualKey::Number3, [this] { navigate(2); });
    bind(VirtualKey::Number4, [this] { navigate(4); });
    bind(VirtualKey::Number5, [this] { navigate(5); });
    bind(VirtualKey::Number6, [this] { navigate(7); });
    bind(
        VirtualKey::O,
        [this] {
            generalSettings = false;
            navigate(0);
        },
        true);
    bind(VirtualKey::R, [this] { refresh(); }, true);
    for (auto [key, mode] : {std::pair{VirtualKey::G, L"global"}, std::pair{VirtualKey::R, L"rule"},
                             std::pair{VirtualKey::D, L"direct"}}) {
        bind(key, [this, mode] {
            if (connected && !editing && object(controller, L"config").HasKey(L"mode"))
                mutate(L"set_proxy_mode", with(L"mode", mode));
        });
    }
    bind(VirtualKey::P, [this] {
        if (canToggle(false))
            mutate(L"set_system_proxy_enabled", enabled(!proxy));
    });
    bind(VirtualKey::T, [this] {
        if (canToggle(true))
            mutate(L"set_tun_enabled", enabled(!tunnel));
    });
    bind(VirtualKey::S, [this] {
        if (page == 7 && ready && !editing && !savingPreferences && settings.HasKey(L"settings")) {
            Json args;
            args.Insert(L"settings", settings.GetNamedObject(L"settings"));
            savePreferences(L"write_settings_snapshot", args);
        }
    });
}

void Shell::navigate(unsigned target) {
    if (target > 8) {
        error(tr(L"Unknown page"));
        return;
    }
    if (!selection.empty() && stream.HasKey(L"stream_id")) {
        Json args;
        args.Insert(L"expected", stream);
        call(L"inspect_connection", args);
    }
    firstRow = 0;
    scroll.ChangeView(nullptr, box_value(0.).as<IReference<double>>(), nullptr, true);
    if (target != 1)
        stopLatency = true;
    if (page != target)
        editorReads.invalidate();
    page = target;
    if (page == 1 && ready && connected)
        readController();
    selection.clear();
    setSearch({});
    reveal = false;
    DWORD value = page | (generalSettings ? 16u : 0u) | (diagnostic ? 32u : 0u);
    auto result =
        RegSetKeyValueW(HKEY_CURRENT_USER, navigationKey, L"Navigation", REG_DWORD, &value, sizeof(value));
    if (result != ERROR_SUCCESS)
        error(tr(L"Cannot save navigation"));
    loadPage();
    render();
}
// Keep the editor in the XAML tree of the native window. One sheet owns
// focus and input. Background refreshes can replace only the underlying page.
void Shell::dismissSheet() {
    editorReads.invalidate();
    if (root.Children().Size() != 2)
        return;
    sheetCancel = {};
    root.Children().RemoveAt(1);
    root.Children().GetAt(0).Visibility(Visibility::Visible);
}
void Shell::present(wstring const &title, UIElement const &content, wstring const &primary, Action submit,
                    Action cancel, std::function<void(TextBlock const &)> submitAsync) {
    if (root.Children().Size() != 1)
        throw hresult_illegal_method_call(tr(L"Service busy or unavailable"));
    editorReads.invalidate();
    auto rows = stack(16);
    auto caption = label(title, 20, true);
    caption.TextWrapping(TextWrapping::Wrap);
    add(rows, caption);
    if (content)
        add(rows, content);
    auto validation = label(L"", 13);
    Automation::AutomationProperties::SetAutomationId(validation, L"SheetValidation");
    validation.Foreground(Brush(rgb(0xcc5522)));
    validation.TextWrapping(TextWrapping::Wrap);
    validation.Visibility(Visibility::Collapsed);
    add(rows, validation);
    auto controls = stack(12, true);
    auto abort = [this] {
        if (savingSheet)
            return;
        auto closeAction = std::move(sheetCancel);
        dismissSheet();
        if (closeAction)
            closeAction();
    };
    auto cancelButton = button((submit || submitAsync) ? tr(L"Cancel") : tr(L"Close"), abort);
    add(controls, cancelButton);
    if (submitAsync) {
        add(controls, button(
                          primary,
                          [this, submitAsync, validation] {
                              if (!savingSheet)
                                  submitAsync(validation);
                          },
                          true));
    } else if (submit) {
        add(controls, button(
                          primary,
                          [this, submit, validation] {
                              try {
                                  submit();
                                  dismissSheet();
                              } catch (hresult_error const &e) {
                                  validation.Text(e.message());
                                  validation.Visibility(Visibility::Visible);
                              }
                          },
                          true));
    }
    controls.HorizontalAlignment(HorizontalAlignment::Right);
    add(rows, controls);
    auto sheet = panel(rows, 24);
    sheet.MaxWidth(660);
    sheet.VerticalAlignment(VerticalAlignment::Center);
    sheet.HorizontalAlignment(HorizontalAlignment::Stretch);
    sheet.KeyDown([abort](auto &&, Input::KeyRoutedEventArgs const &event) {
        if (event.Key() == winrt::Windows::System::VirtualKey::Escape) {
            event.Handled(true);
            abort();
        }
    });
    sheetCancel = std::move(cancel);
    root.Children().Append(sheet);
    root.Children().GetAt(0).Visibility(Visibility::Collapsed);
    if (auto editor = content.try_as<Control>())
        editor.Focus(FocusState::Programmatic);
    else
        cancelButton.Focus(FocusState::Programmatic);
}
void Shell::info(wstring const &title, wstring const &data) {
    auto block = label(data);
    Automation::AutomationProperties::SetAutomationId(block, L"DesktopInfoText");
    block.IsTextSelectionEnabled(true);
    block.TextWrapping(TextWrapping::Wrap);
    ScrollViewer box;
    box.Content(block);
    box.MaxHeight(390);
    present(title, box);
}
void Shell::confirm(wstring const &title, Action const &success) {
    present(title, nullptr, tr(L"Confirm"), success);
}
void Shell::input(wstring const &title, wstring const &initial, std::function<void(wstring)> const &save,
                  bool multiline) {
    TextBox box;
    box.Text(initial);
    box.AcceptsReturn(multiline);
    box.TextWrapping(TextWrapping::Wrap);
    Automation::AutomationProperties::SetName(box, title);
    if (multiline) {
        box.MinHeight(220);
        box.MaxHeight(365);
    }
    present(title, box, tr(L"Apply"), [box, save] { save(wstring(box.Text())); });
}
static void position(Canvas const &canvas, FrameworkElement const &child, double x, double y) {
    Canvas::SetLeft(child, x);
    Canvas::SetTop(child, y);
    canvas.Children().Append(child);
}
Canvas Shell::orb() {
    Canvas ocean;
    ocean.Width(323);
    ocean.Height(150);
    ocean.IsHitTestVisible(false);
    for (int i = 0; i < 13; i++) {
        Shapes::Polyline wave;
        wave.Stroke(Brush(rgb(i % 2 ? 0x60aef5 : 0xffffff, 120)));
        wave.StrokeThickness(i % 4 ? 1.1 : 4);
        Media::PointCollection points;
        for (int n = 0; n < 83; n++) {
            double x = n * 4.0;
            points.Append(
                {static_cast<float>(x), static_cast<float>(102 + 31 * sin(0.022 * x + 2.6 + i * 0.055) +
                                                           i * 1.5 + 6 * cos(i * 0.83 + x * 0.018))});
        }
        wave.Points(points);
        ocean.Children().Append(wave);
    }
    Canvas sphere;
    sphere.Width(142);
    sphere.Height(142);
    auto ellipse = [&sphere](double x, double y, double w, double h, Color color) {
        Shapes::Ellipse e;
        e.Width(w);
        e.Height(h);
        e.Fill(Brush(color));
        position(sphere, e, x, y);
        return e;
    };
    auto bubble = ellipse(0, 0, 140, 140, rgb(0x68adfe, 100));
    bubble.Stroke(Brush(rgb(0xffffff, 190)));
    bubble.StrokeThickness(2.5);
    Media::LinearGradientBrush glass;
    glass.StartPoint({0, 0});
    glass.EndPoint({0.7f, 1});
    for (auto [offset, color] : {std::pair{0., rgb(0xffffff, 236)}, std::pair{0.4, rgb(0x3b89e5, 115)},
                                 std::pair{0.82, rgb(0x317fde, 60)}, std::pair{1., rgb(0xb8ffff, 210)}}) {
        Media::GradientStop stop;
        stop.Offset(offset);
        stop.Color(color);
        glass.GradientStops().Append(stop);
    }
    bubble.Fill(glass);
    auto fur = dark ? rgb(0xe7f7ff) : rgb(0x15396a);
    Shapes::Polygon cat;
    Media::PointCollection shape;
    for (Point p :
         std::initializer_list<Point>{{44, 95}, {49, 42}, {63, 55}, {76, 54}, {91, 41}, {96, 98}, {52, 98}})
        shape.Append(p);
    cat.Points(shape);
    cat.Fill(Brush(fur));
    sphere.Children().Append(cat);
    Shapes::Polyline tail;
    Media::PointCollection curl;
    for (int step = 0; step <= 28; step++) {
        const double angle = 1.32 + step * 0.136;
        curl.Append({static_cast<float>(40 + 10 * cos(angle)), static_cast<float>(80 + 11 * sin(angle))});
    }
    tail.Points(curl);
    tail.Stroke(Brush(fur));
    tail.StrokeThickness(5);
    tail.StrokeEndLineCap(Media::PenLineCap::Round);
    sphere.Children().Append(tail);
    ellipse(35, 76, 34, 22, fur);
    for (double x : {59., 81.})
        ellipse(x, 65, 7, 7, dark ? rgb(0x12315b) : rgb(0xffffff));
    ellipse(22, 21, 18, 10, rgb(0xffffff, 198));
    ellipse(126, 60, 5, 25, rgb(0xffffff, 156));
    ellipse(38, 122, 62, 9, rgb(0xbbeeff, 130));
    auto phase = text(object(object(engine, L"snapshot"), L"state"), L"state");
    auto pendingChange =
        phase.ends_with(L"_starting") || phase.ends_with(L"_stopping") || phase == L"tunnel_installing";
    if (phase == L"failed" || phase == L"awaiting_approval" || engine.HasKey(L"service_approval")) {
        ellipse(109, 106, 22, 22, rgb(phase == L"failed" ? 0xe54050 : 0xe29016));
        auto mark = label(L"!", 14, true);
        mark.Foreground(Brush(rgb(0xffffff)));
        position(sphere, mark, 118, 107);
    } else if (pendingChange) {
        ProgressRing spinner;
        spinner.IsActive(true);
        spinner.Width(22);
        spinner.Height(22);
        position(sphere, spinner, 109, 106);
    }
    position(ocean, sphere, 139, 3);
    if (!connected)
        sphere.Opacity(pendingChange ? 0.76 : 0.54);
    if (connected && winrt::Windows::UI::ViewManagement::UISettings().AnimationsEnabled()) {
        auto visual = Hosting::ElementCompositionPreview::GetElementVisual(sphere);
        auto move = visual.Compositor().CreateScalarKeyFrameAnimation();
        move.InsertKeyFrame(0, 0);
        move.InsertKeyFrame(0.5f, 6.5f);
        move.InsertKeyFrame(1, 0);
        move.Duration(5s);
        move.IterationBehavior(winrt::Microsoft::UI::Composition::AnimationIterationBehavior::Forever);
        visual.StartAnimation(L"Offset.Y", move);
    }
    return ocean;
}
void Shell::plot() {
    chart.Children().Clear();
    const double width = chart.ActualWidth();
    if (width <= 0)
        return;
    for (int i = 0; i <= 3; i++) {
        Shapes::Line grid;
        grid.X2(width);
        grid.Y1(i * 35.0 + 2);
        grid.Y2(i * 35.0 + 2);
        grid.Stroke(Brush(dark ? rgb(0xb5daf3, 50) : rgb(0x4278b5, 45)));
        grid.StrokeThickness(1);
        Media::DoubleCollection dash;
        dash.Append(3);
        dash.Append(4);
        grid.StrokeDashArray(dash);
        chart.Children().Append(grid);
    }
    auto samples = array(frame, L"history");
    double peak = 1;
    double upPeak = 0, downPeak = 0;
    for (auto const &item : samples) {
        auto row = item.GetObject();
        upPeak = std::max(upPeak, row.GetNamedNumber(L"up"));
        downPeak = std::max(downPeak, row.GetNamedNumber(L"down"));
        peak = std::max({peak, upPeak, downPeak});
    }
    auto summary = [&](hstring const &key, double high) {
        auto value = field(frame, key);
        return (value.ValueType() == Kind::Number ? quantity(value.GetNumber()) : L"—") + L"   " +
               tr(L"Peak") + L" " + (samples.Size() ? quantity(high) + L"/s" : L"—");
    };
    totals.Text(L"↓  " + summary(L"download", downPeak) + L"      ↑  " + summary(L"upload", upPeak));
    for (auto const &key : {L"down"sv, L"up"sv}) {
        Shapes::Polyline line{nullptr};
        Media::PointCollection points{nullptr};
        for (auto const &item : samples) {
            auto row = item.GetObject();
            if (!line || flag(row, L"start")) {
                line = Shapes::Polyline();
                points = Media::PointCollection();
                line.Points(points);
                line.Stroke(Brush(key == L"up" ? rgb(0x12b8b0) : blue()));
                line.StrokeThickness(2);
                chart.Children().Append(line);
            }
            double x = (1 - row.GetNamedNumber(L"age") / 60) * width;
            double y = 107 - 100 * row.GetNamedNumber(key) / peak;
            points.Append({static_cast<float>(x), static_cast<float>(y)});
        }
    }
}
// The four PNGs are PE resources, so the MSI needs no loose image files.
// Decode each small image once per window and reuse it across page refreshes.
static Media::Imaging::BitmapImage serviceBitmap(WORD id) {
    using winrt::Windows::Storage::Streams::IRandomAccessStream;
    auto module = GetModuleHandleW(nullptr);
    auto resource = FindResourceW(module, MAKEINTRESOURCEW(id), MAKEINTRESOURCEW(10)); // RT_RCDATA
    if (!resource)
        throw_last_error();
    auto length = SizeofResource(module, resource);
    auto data = LoadResource(module, resource);
    if (!data || !length)
        throw_last_error();
    auto bytes = static_cast<BYTE const *>(LockResource(data));
    if (!bytes)
        throw hresult_error(E_FAIL);
    com_ptr<::IStream> memory;
    memory.attach(SHCreateMemStream(bytes, length));
    if (!memory)
        throw hresult_error(E_OUTOFMEMORY);
    IRandomAccessStream stream{nullptr};
    check_hresult(CreateRandomAccessStreamOverStream(memory.get(), BSOS_DEFAULT, guid_of<IRandomAccessStream>(),
                                                    put_abi(stream)));
    Media::Imaging::BitmapImage source;
    source.SetSource(stream);
    return source;
}

FrameworkElement Shell::serviceTitle(wstring const &name) {
    auto caption = label(name, 14, true);
    for (auto &brand : serviceIcons) {
        if (name != brand.name)
            continue;
        if (!brand.source)
            brand.source = serviceBitmap(brand.resource);
        Image mark;
        Automation::AutomationProperties::SetAutomationId(mark, L"ServiceIcon-" + name);
        mark.Source(brand.source);
        Border tile;
        tile.Width(28);
        tile.Height(28);
        tile.CornerRadius(CornerRadius{7, 7, 7, 7});
        tile.Background(Brush(rgb(0xffffff)));
        if (name == L"Claude")
            tile.Padding(Thickness{4, 4, 4, 4});
        tile.Child(mark);
        auto title = columns(tile, caption, 28, true);
        title.ColumnSpacing(10);
        return title;
    }
    // A new diagnostic service can still be identified by its reported name.
    return caption;
}

void Shell::overview() {
    auto hero = stack(6);
    auto left = stack(14);
    add(left, label(wstring(status.Text()), 15, true));
    wstring node = tr(L"Choose node"), profile = tr(L"No profile");
    auto groups = array(object(controller, L"proxies"), L"groups");
    if (groups.Size()) {
        auto group = groups.GetAt(groupIndex(groups)).GetObject();
        node = text(group, L"now", tr(L"Not provided"));
        if (groups.Size() > 1)
            node = text(group, L"name") + L" · " + node;
    }
    for (auto const &row : array(profiles, L"profiles"))
        if (flag(row.GetObject(), L"active"))
            profile = text(row.GetObject(), L"name");
    auto choose = button(node + L"  ﹀", [this] { navigate(1); });
    choose.FontSize(29);
    choose.FontWeight(winrt::Windows::UI::Text::FontWeight{700});
    choose.Background(Brush(rgb(0, 0)));
    choose.BorderBrush(Brush(rgb(0, 0)));
    choose.Padding(Thickness{0, 0, 0, 0});
    choose.MaxWidth(310);
    add(left, choose);
    add(left, label(profile, 14, false, true));
    add(hero, columns(left, orb(), 326));
    auto controls = stack(7, true);
    auto mode = text(object(controller, L"config"), L"mode");
    for (auto pair : {std::pair{tr(L"Global"), L"global"}, std::pair{tr(L"Rule"), L"rule"},
                      std::pair{tr(L"Direct"), L"direct"}}) {
        auto entry = choiceButton(
            pair.first, [this, pair] { mutate(L"set_proxy_mode", with(L"mode", pair.second)); },
            _wcsicmp(pair.second, mode.c_str()) == 0);
        entry.IsEnabled(connected && canSwitch());
        add(controls, entry);
    }
    if (!ready || !engine.HasKey(L"snapshot")) {
        add(controls,
            label(wstring(tr(L"System Proxy")) + L"  —     " + tr(L"TUN Mode") + L"  —", 14, false, true));
    } else {
        add(controls,
            toggle(
                tr(L"System Proxy"), proxy,
                [this](bool v) { mutate(L"set_system_proxy_enabled", enabled(v)); }, canToggle(false)));
        add(controls, toggle(
                          tr(L"TUN Mode"), tunnel,
                          [this](bool v) { mutate(L"set_tun_enabled", enabled(v)); }, canToggle(true)));
    }
    add(hero, controls);
    auto banner = panel(hero, 18);
    banner.Background(dark ? blend(rgb(0x122942), rgb(0x1e4677)) : blend(rgb(0xf9fcff), rgb(0xd8edff)));
    add(body, banner);
    auto traffic = stack(12);
    add(traffic, label(wstring(tr(L"Live traffic")) + L"     ·     " + tr(L"Last 60 seconds"), 16, true));
    auto values = stack(20, true);
    readDown = label(L"", 20, true);
    readUp = label(L"", 20, true);
    readDown.Foreground(Brush(blue()));
    readUp.Foreground(Brush(rgb(0x0aafac)));
    add(values, readDown);
    add(values, readUp);
    add(traffic, values);
    totals = label(L"", 12, false, true);
    add(traffic, totals);
    chart = Canvas();
    chart.Height(113);
    add(traffic, chart);
    add(traffic, columns(label(L"−60 s", 12, false, true), label(tr(L"Now"), 12, false, true), 43));
    auto services = stack(14);
    add(services, button(wstring(tr(L"Service status")) + L"    ›", [this] {
            diagnostic = true;
            navigate(5);
        }));
    for (auto const &brand : serviceIcons) {
        auto name = brand.name;
        wstring ms = L"—";
        for (auto const &item : array(report, L"services")) {
            auto service = item.GetObject();
            if (text(service, L"name") != name)
                continue;
            auto response = object(service, L"response"), v = object(response, L"value");
            ms =
                v.HasKey(L"elapsed_ms") ? text(v, L"elapsed_ms") + L" ms" : text(response, L"reason", L"—");
            if (text(v, L"http_status") == L"429")
                ms = wstring(tr(L"Rate limited")) + L" " + ms;
        }
        add(services, columns(serviceTitle(name), label(ms, 13, false, true), 90));
    }
    add(services, label(stale                        ? tr(L"Out of date")
                        : report.HasKey(L"services") ? tr(L"Last check · HTTP response time")
                                                     : tr(L"Not checked yet"),
                        12, false, true));
    if (root.ActualWidth() > 0 && root.ActualWidth() < 1000) {
        add(body, panel(traffic));
        add(body, panel(services));
    } else
        add(body, columns(panel(traffic), panel(services), 283));
    count = label(L"", 15, true);
    add(body, panel(columns(count,
                            button(wstring(tr(L"View connection path")) + L"   ›",
                                   [this] {
                                       diagnostic = false;
                                       navigate(5);
                                   }),
                            160),
                    12));
}
void Shell::general() {
    auto effective = object(runtime, L"effective");
    auto caps = object(engine, L"capabilities");
    auto row = [this](wstring const &title, FrameworkElement const &item) {
        auto entry = columns(label(title, 14, true), item, 190);
        add(body, panel(entry, 9));
    };
    auto edit = [this] { networkForm(); };
    auto portControl =
        button(text(effective, L"mixed_port", L"—"), [this] { editRuntime(L"mixed_port"); });
    Automation::AutomationProperties::SetAutomationId(portControl, L"MixedPort");
    row(tr(L"Port"), portControl);
    auto copy = button(tr(L"Copy proxy commands for PowerShell"), [this, effective] {
        using namespace winrt::Windows::ApplicationModel::DataTransfer;
        auto port = to_wstring(portNumber(text(effective, L"mixed_port"), tr(L"Invalid port or MTU")));
        DataPackage package;
        package.SetText(L"$env:https_proxy = \"http://127.0.0.1:" + port +
                        L"\"\r\n$env:http_proxy = \"http://127.0.0.1:" + port +
                        L"\"\r\n$env:all_proxy = \"socks5://127.0.0.1:" + port + L"\"");
        Clipboard::SetContent(package);
        Clipboard::Flush();
    });
    copy.IsEnabled(effective.HasKey(L"mixed_port"));
    row(L"PowerShell", copy);
    auto lan = button(tr(L"Access scope…"), edit);
    ToolTipService::SetToolTip(lan,
                               box_value(hstring(tr(L"LAN sharing uses a separate listener restricted to "
                                                    L"explicitly trusted private source networks."))));
    row(tr(L"Allow LAN"), lan);
    row(tr(L"Log level"), button(text(effective, L"log_level", L"—"), edit));
    row(L"IPv6 DNS", toggle(
                         L"IPv6", flag(effective, L"ipv6_dns_enabled"),
                         [this](bool v) {
                             auto a = enabled(v);
                             a.Insert(L"setting", Value::CreateStringValue(L"ipv6_dns_enabled"));
                             mutate(L"set_runtime_switch", a);
                         },
                         ready));
    auto core = button(connected ? tr(L"Stop") : tr(L"Start"),
                       [this] { mutate(L"set_core_enabled", enabled(!connected)); });
    core.IsEnabled(canSwitch() && (connected || flag(caps, L"local_proxy")));
    if (flag(engine, L"startup_recovery_available"))
        row(tr(L"Engine"),
            button(tr(L"Recover background services"), [this] { mutate(L"reconcile_startup_services"); }));
    else
        row(tr(L"Engine"), core);
    auto snapshot = object(engine, L"snapshot");
    auto engineState = object(snapshot, L"state");
    auto desired = text(snapshot, L"desired_mode");
    for (bool tun : {true, false}) {
        if ((tun ? tunnel : proxy) ||
            (desired != L"tunnel_system_proxy" && desired != (tun ? L"tunnel" : L"system_proxy")))
            continue;
        auto recovery = stack(8, true);
        auto command = tun ? L"set_tun_enabled" : L"set_system_proxy_enabled";
        add(recovery, label(tun ? tr(L"TUN Mode") : tr(L"System Proxy"), 14, true));
        if (text(engineState, L"state") == L"failed" && !flag(engineState, L"recheck_pending") &&
            flag(caps, tun ? L"tunnel" : L"system_proxy")) {
            auto retry = button(tr(L"Retry"), [this, command] { mutate(command, enabled(true)); });
            retry.IsEnabled(ready && !editing);
            add(recovery, retry);
        }
        auto cancel = button(tr(L"Cancel request"), [this, command] { mutate(command, enabled(false)); });
        cancel.IsEnabled(ready && !editing);
        add(recovery, cancel);
        add(body, panel(recovery));
    }
    row(L"TUN MTU", button(text(effective, L"tunnel_mtu", L"—"), [this] { editRuntime(L"tunnel_mtu"); }));
    row(tr(L"Home Directory"), button(tr(L"Open"), [this] { call(L"reveal_home_directory"); }));
    row(tr(L"GeoIP Database"), button(tr(L"Check file"), [this] {
            call(L"geoip_database_status", Json{}, [this](auto const &data) {
                auto database = data.GetObject();
                auto found = database.GetNamedBoolean(L"present");
                info(tr(L"GeoIP Database"),
                     (found ? text(database, L"file_name") : wstring(tr(L"Database not found"))) + L"\n" +
                         text(database, L"path"));
            });
        }));
    row(tr(L"TUN Mode"),
        toggle(
            L"TUN", tunnel, [this](bool v) { mutate(L"set_tun_enabled", enabled(v)); }, canToggle(true)));
    row(tr(L"System DNS"), button(tr(L"System DNS"), [this] {
            info(tr(L"TUN Mode"),
                 wstring(tr(L"TUN Mode uses a Windows virtual network adapter to route traffic. The switch "
                            L"is available only when Windows tunnel support is ready.")) +
                     L"\n\n" +
                     tr(L"This app does not change Windows network adapter DNS settings. Manage DNS for "
                        L"each active adapter in Windows Settings → Network & internet."));
        }));
    row(L"Mixin", button(tr(L"Unavailable"), [this] {
            info(L"Mixin", tr(L"Mixin is unavailable: the engine configuration is projected by the app, "
                              L"and an imported document may only describe routing and outbound policy."));
        }));
    row(tr(L"System Proxy"),
        toggle(
            tr(L"System Proxy"), proxy, [this](bool v) { mutate(L"set_system_proxy_enabled", enabled(v)); },
            canToggle(false)));
    row(tr(L"Start with Windows"),
        toggle(
            tr(L"Launch at login"), flag(object(settings, L"settings"), L"launch_at_login"),
            [this](bool v) { changePreference(L"launch_at_login", Value::CreateBooleanValue(v)); },
            ready && settings.HasKey(L"settings") && !savingPreferences && !editing));
}

void Shell::check(wstring const &command) {
    if (checking) {
        call(L"cancel_connection_diagnostics", with(L"request_id", checkId));
        return;
    }
    GUID id{};
    check_hresult(CoCreateGuid(&id));
    checkId = wstring(to_hstring(winrt::guid(id)));
    checking = true;
    reveal = false;
    auto args = with(L"request_id", checkId);
    if (command == L"connection_ip_information")
        args.Insert(L"ip", field(object(object(report, L"routed_egress"), L"value"), L"ip"));
    checkedProbe(command, args);
    render();
}
void Shell::diagnostics() {
    auto actions = stack(10, true);
    add(actions,
        label(stale ? wstring(tr(L"Service status")) + L" · " + tr(L"Out of date") : tr(L"Service status"),
              17, true));
    add(actions, button(reveal ? tr(L"Hide IP") : tr(L"Show IP"), [this] {
            reveal = !reveal;
            render();
        }));
    auto probe = button(
        checking ? tr(L"Cancel checks") : tr(L"Check again"), [this] { check(L"connection_diagnostics"); },
        true);
    probe.IsEnabled(ready);
    add(actions, probe);
    add(body, actions);
    auto path = [this](hstring const &key, wstring const &title) {
        auto values = stack();
        auto r = object(report, key), v = object(r, L"value");
        add(values, label(title, 14, false, true));
        add(values,
            label(checking ? tr(L"Checking…") : text(v, L"country", L"—") + L"   " + text(v, L"colo"), 20,
                  true));
        add(values, label(v.HasKey(L"ip") ? (reveal ? text(v, L"ip") : tr(L"IP hidden"))
                                          : text(r, L"reason", tr(L"Not checked yet"))));
        return panel(values);
    };
    add(body, columns(path(L"system_egress", tr(L"System request path")),
                      path(L"routed_egress", tr(L"Proxy request path")), 310));
    auto families = stack(20, true);
    for (auto key : {L"ipv4", L"ipv6"}) {
        auto r = object(report, key);
        auto detail =
            r.HasKey(L"value") ? (reveal ? text(r, L"value") : tr(L"Hidden")) : text(r, L"reason", L"—");
        add(families, label(wstring(key) + L" · " + detail));
    }
    add(body, families);
    auto list = stack(16);
    auto headings = stack(30, true);
    for (auto [heading, width] :
         {std::pair{tr(L"Service"), 140.}, std::pair{tr(L"HTTP response"), 115.},
          std::pair{tr(L"Service exit"), 140.}, std::pair{tr(L"HTTP duration"), 105.}}) {
        auto cell = label(heading, 13, false, true);
        cell.Width(width);
        add(headings, cell);
    }
    add(list, headings);
    for (auto const &item : array(report, L"services")) {
        auto service = item.GetObject(), r = object(service, L"response"), v = object(r, L"value"),
             e = object(service, L"egress");
        auto code = text(v, L"http_status", L"");
        auto verdict = code == L"429"           ? tr(L"Rate limited")
                       : code == L"401"         ? tr(L"Sign-in required")
                       : code == L"403"         ? tr(L"Access denied")
                       : code.starts_with(L"2") ? tr(L"Reachable")
                       : code.starts_with(L"3") ? tr(L"Redirect")
                                                : L"";
        auto exitIP = object(e, L"value");
        auto address = exitIP.HasKey(L"ip") ? (reveal ? text(exitIP, L"ip") : tr(L"Hidden"))
                                            : text(e, L"reason", tr(L"Not provided"));
        auto row = stack(30, true);
        auto name = serviceTitle(text(service, L"name"));
        name.Width(140);
        add(row, name);
        if (checking)
            add(row, label(tr(L"Waiting for report")));
        else {
            auto http = label(code.empty() ? text(r, L"reason") : wstring(verdict) + L" " + code);
            http.Width(115);
            add(row, http);
            auto location = label(address);
            location.Width(140);
            location.IsTextSelectionEnabled(true);
            add(row, location);
            add(row, label(text(v, L"elapsed_ms", L"—") + L" ms"));
        }
        add(list, row);
    }
    if (!report.HasKey(L"services"))
        add(list, label(checking ? tr(L"Waiting for report") : tr(L"Not checked yet")));
    add(body, panel(list));
    auto note = label(wstring(tr(L"Checks contact Cloudflare, ipify, Claude, ChatGPT and Anthropic. System "
                                 L"requests may also use a VPN or TUN.")) +
                          L" " + tr(L"DNS uses bash.ws. UDP uses Cloudflare STUN from this app."),
                      12, false, true);
    note.TextWrapping(TextWrapping::Wrap);
    add(body, note);
    auto tools = stack(14, true);
    auto ip = button(tr(L"IP information"), [this] {
        confirm(tr(L"Send this exit IP to IPQuery?"), [this] { check(L"connection_ip_information"); });
    });
    ip.IsEnabled(!stale && object(object(report, L"routed_egress"), L"value").HasKey(L"ip"));
    add(tools, ip);
    add(tools, button(tr(L"Check DNS"), [this] { check(L"connection_dns_check"); }));
    add(tools, button(tr(L"Check UDP"), [this] { check(L"connection_udp_check"); }));
    for (auto const &tool : tools.Children()) {
        auto b = tool.as<Button>();
        b.IsEnabled(b.IsEnabled() && ready && !checking);
    }
    add(body, tools);
    showProbe();
}
void Shell::connectionSortControls() {
    auto controls = stack(10, true);
    ComboBox order;
    for (auto title : {tr(L"Start time"), tr(L"Host"), tr(L"Uploaded"), tr(L"Downloaded"),
                       tr(L"Transfer speed"), tr(L"Upload speed"), tr(L"Download speed")})
        order.Items().Append(box_value(hstring(title)));
    order.SelectedIndex(static_cast<int32_t>(connectionOrder));
    order.SelectionChanged([this](auto const &sender, auto const &) {
        auto index = sender.template as<ComboBox>().SelectedIndex();
        if (index < 0 || index > static_cast<int32_t>(Order::Down))
            return;
        connectionOrder = static_cast<Order>(index);
        descending = false;
        firstRow = 0;
        render();
    });
    add(controls, order);
    add(controls, button(descending ? tr(L"Descending order") : tr(L"Ascending order"), [this] {
            descending = !descending;
            firstRow = 0;
            render();
        }));
    if (!query.empty() && !expression)
        add(controls, label(tr(L"Plain text search"), 13, false, true));
    add(body, controls);
}

void Shell::connections() {
    auto actions = stack(8, true);
    liveCount = label(L"", 18, true);
    add(actions, liveCount);
    auto action = streamAction(paused, stream.HasKey(L"stream_id"));
    auto connectionAction = action == StreamAction::Resume ? tr(L"Resume") :
                            action == StreamAction::Pause ? tr(L"Pause") : tr(L"Retry");
    add(actions, button(connectionAction, [this] {
            if (streamAction(paused, stream.HasKey(L"stream_id")) != StreamAction::Pause) {
                paused = false;
                if (connected)
                    startStream(false);
                else
                    refresh();
            } else {
                Json args;
                args.Insert(L"expected", stream);
                call(L"stop_connections_stream", args, [this, expected = stream](auto const &) {
                    if (!sameStream(expected, stream))
                        return;
                    paused = true;
                    stream = Json{};
                    render();
                });
            }
        }));
    add(actions, button(tr(L"Search"), [this] {
            input(tr(L"Search domains, processes or rules"), query, [this](wstring q) {
                setSearch(std::move(q));
                render();
            });
        }));
    if (stream.HasKey(L"stream_id")) {
        Json args;
        args.Insert(L"expected", stream);
        add(actions, button(tr(L"Close all"), [this, args] {
                confirm(tr(L"Close all connections?"),
                        [this, args] { mutate(L"close_all_connections", args); });
            }));
    }
    add(body, actions);
    connectionSortControls();
    auto &view = liveRows.emplace();
    view.list.Spacing(6);
    view.detail.Spacing(10);
    view.partial = label(L"", 13, false, true);
    view.empty = label(L"", 14, false, true);
    auto list = stack(0);
    add(list, view.empty);
    add(list, view.list);
    auto inspector = panel(view.detail);
    inspector.Visibility(Visibility::Collapsed);
    view.layout = columns(panel(list), inspector, 0);
    view.layout.ColumnSpacing(0);
    auto content = stack(10);
    add(content, view.pager);
    add(content, view.partial);
    add(content, view.layout);
    add(body, content);
    updateConnectionRows();
}

// A sample can arrive between pointer down and up, or between acquiring
// and invoking a UI Automation peer. Reconcile only the current page and
// retain controls for the same stream, connection id and start instant.
void Shell::updateConnectionRows() {
    liveCount.Text(wstring(tr(L"Live connections")) + L"   " + text(frame, L"count", L"—"));
    auto &view = liveRows.value();
    const auto all = array(frame, L"connections");
    // Extract WinRT keys once per row, then create at most one page of controls.
    struct Entry {
        Json row;
        wstring host;
        std::optional<double> key;
    };
    std::vector<Entry> rows;
    rows.reserve(all.Size());
    for (auto const &value : all) {
        auto row = value.GetObject(), meta = object(row, L"metadata");
        auto host = text(meta, L"host");
        if (host.empty())
            host = text(meta, L"destinationIP", L"—");
        if (!query.empty()) {
            auto line = host + L" " + text(meta, L"sourceIP") + L" " + text(meta, L"destinationIP") +
                        L" " + text(meta, L"network") + L" " + text(meta, L"type") + L" " + text(row, L"rule");
            if (showProcess)
                line += L" " + text(meta, L"processPath");
            for (auto const &chain : array(row, L"chains"))
                line += L" " + wstring(chain.GetString());
            if (!matches(line))
                continue;
        }
        std::optional<double> key;
        switch (connectionOrder) {
        case Order::Host:
            break;
        case Order::Start: {
            auto stamp = field(row, L"started_ms");
            if (stamp.ValueType() == Kind::Number)
                key = stamp.GetNumber();
            break;
        }
        case Order::Uploaded:
            key = row.GetNamedNumber(L"upload");
            break;
        case Order::Downloaded:
            key = row.GetNamedNumber(L"download");
            break;
        case Order::Speed:
        case Order::Up:
        case Order::Down: {
            auto sample = field(row, L"rate");
            if (sample.ValueType() == Kind::Object) {
                auto metrics = sample.GetObject();
                double sent = metrics.GetNamedNumber(L"up"), received = metrics.GetNamedNumber(L"down");
                key = connectionOrder == Order::Speed ? sent + received
                      : connectionOrder == Order::Up  ? sent
                                                      : received;
            }
            break;
        }
        }
        rows.push_back({row, std::move(host), key});
    }
    std::stable_sort(rows.begin(), rows.end(), [this](Entry const &a, Entry const &b) {
        if (connectionOrder == Order::Host) {
            int cmp = CompareStringOrdinal(a.host.c_str(), -1, b.host.c_str(), -1, TRUE);
            return cmp == (descending ? CSTR_GREATER_THAN : CSTR_LESS_THAN);
        }
        if (!a.key || !b.key)
            return a.key.has_value() && !b.key.has_value();
        return descending ? *a.key > *b.key : *a.key < *b.key;
    });
    if (!view.pagination || *view.pagination != std::pair{firstRow, rows.size()}) {
        view.pager.Children().Clear();
        paginate(rows.size(), view.pager);
        view.pager.Visibility(rows.size() > batchSize ? Visibility::Visible : Visibility::Collapsed);
        view.pagination = std::pair{firstRow, rows.size()};
    }
    // Slots that leave the bounded page lose their command targets.
    std::vector<std::shared_ptr<ConnectionItem>> previous;
    previous.swap(view.items);
    view.items.reserve(std::min(rows.size(), batchSize));
    std::shared_ptr<ConnectionItem> selected;
    wstring selectedProcess, selectedHost;
    for (size_t i = firstRow; i < std::min(rows.size(), firstRow + batchSize); ++i) {
        auto const &row = rows[i].row;
        auto const &host = rows[i].host;
        auto process = showProcess ? text(object(row, L"metadata"), L"processPath") : wstring{};
        auto name = process.substr(process.find_last_of(L"\\/") + 1);
        auto id = text(row, L"id");
        wstring value = L"—";
        if (connectionOrder == Order::Start || connectionOrder == Order::Host)
            value = L"↓ " + rate(object(row, L"rate"), L"down");
        else if (rows[i].key) {
            value = quantity(*rows[i].key);
            if (connectionOrder != Order::Uploaded && connectionOrder != Order::Downloaded)
                value += L"/s";
        }
        auto start = text(row, L"start");
        auto found = std::find_if(previous.begin(), previous.end(), [&](auto const &old) {
            return old && !id.empty() && old->id == id && old->start == start;
        });
        auto item = found != previous.end() ? std::move(*found) : std::make_shared<ConnectionItem>();
        auto caption = name + L"  " + host + L"    " + value;
        bool active = !id.empty() && selection == id && selectionStart == start;
        if (!item->control) {
            item->id = id;
            item->start = start;
            item->control = button(
                caption,
                [this, target = std::weak_ptr(item)] {
                    // Once removed or rebound, an old button must not address
                    // a replacement row, even if its id has been reused.
                    auto current = target.lock();
                    if (!current)
                        return;
                    bool clear = selection == current->id && selectionStart == current->start;
                    selection = clear ? wstring{} : current->id;
                    selectionStart = clear ? wstring{} : current->start;
                    if (stream.HasKey(L"stream_id")) {
                        auto request = clear ? Json{} : with(L"id", current->id);
                        request.Insert(L"expected", stream);
                        call(L"inspect_connection", request);
                    }
                    render();
                },
                active);
            item->control.IsEnabled(!id.empty());
            item->control.HorizontalAlignment(HorizontalAlignment::Stretch);
            item->control.Height(54);
        } else {
            if (item->caption != caption)
                item->control.Content(box_value(hstring(caption)));
            if (item->selected != active)
                styleButton(item->control, active);
        }
        item->caption = std::move(caption);
        item->selected = active;
        item->data = row;
        view.items.push_back(item);
        if (active) {
            selected = item;
            selectedProcess = name;
            selectedHost = host;
        }
    }

    auto controls = view.list.Children();
    for (auto const &gone : previous) {
        uint32_t index{};
        if (gone && controls.IndexOf(gone->control, index))
            controls.RemoveAt(index);
    }
    previous.clear();
    for (uint32_t index = 0; index < view.items.size(); ++index) {
        auto const &control = view.items[index]->control;
        if (index < controls.Size() && controls.GetAt(index) == control)
            continue;
        uint32_t old{};
        if (controls.IndexOf(control, old))
            controls.RemoveAt(old);
        controls.InsertAt(index, control);
    }
    bool partial = frame.HasKey(L"count") && frame.GetNamedNumber(L"count") > all.Size();
    view.partial.Visibility(partial ? Visibility::Visible : Visibility::Collapsed);
    if (partial)
        view.partial.Text(std::format(L"{} / {}", all.Size(), text(frame, L"count")));
    view.empty.Visibility(view.items.empty() ? Visibility::Visible : Visibility::Collapsed);
    if (view.items.empty())
        view.empty.Text(paused                    ? tr(L"Paused")
                        : !frame.HasKey(L"count") ? tr(L"Unavailable")
                                                  : tr(L"No connections"));
    updateConnectionDetail(selected, selectedProcess, selectedHost);
}

void Shell::updateConnectionDetail(std::shared_ptr<ConnectionItem> const &item,
                                   wstring const &name, wstring const &host) {
    auto &view = liveRows.value();
    auto &detail = view.detail;
    auto previous = view.inspected.lock();
    if (previous != item || (!item && detail.Children().Size())) {
        view.layout.ColumnSpacing(item ? 14 : 0);
        view.layout.ColumnDefinitions().GetAt(1).Width(GridLength{item ? 290. : 0., GridUnitType::Pixel});
        view.layout.Children().GetAt(1).Visibility(item ? Visibility::Visible : Visibility::Collapsed);
    }
    if (!item) {
        if (detail.Children().Size()) {
            detail.Children().Clear();
            view.inspected.reset();
            view.host.clear();
            view.rule.clear();
            view.process.clear();
            view.chains.clear();
            view.rateLabel = view.uploaded = view.downloaded = nullptr;
            view.graph = nullptr;
        }
        return;
    }
    auto const &row = item->data;
    auto rule = text(row, L"rule", L"—");
    auto chains = array(row, L"chains");
    auto path = chains.Stringify();
    if (previous != item || name != view.process || host != view.host || rule != view.rule || path != view.chains) {
        detail.Children().Clear();
        view.inspected = item;
        view.process = name;
        view.host = host;
        view.rule = rule;
        view.chains = path;
        add(detail, label(tr(L"Connection path"), 18, true));
        if (showProcess)
            add(detail, label(name.empty() ? tr(L"Not provided") : name));
        auto address = label(host);
        address.IsTextSelectionEnabled(true);
        add(detail, address);
        if (!host.empty() && host != L"—")
            add(detail, button(tr(L"Copy host"), [host] {
                    using namespace winrt::Windows::ApplicationModel::DataTransfer;
                    DataPackage package;
                    package.SetText(host);
                    Clipboard::SetContent(package);
                    Clipboard::Flush();
                }));
        add(detail, label(wstring(tr(L"Matched rule")) + L"   " + rule));
        for (auto const &chain : chains)
            add(detail, label(L"↓   " + wstring(chain.GetString()), 15, true));
        view.rateLabel = label(L"");
        view.uploaded = label(L"");
        view.downloaded = label(L"");
        view.graph = Canvas{};
        view.graph.Height(70);
        add(detail, view.rateLabel);
        add(detail, view.graph);
        add(detail, view.uploaded);
        add(detail, view.downloaded);
        add(detail, button(tr(L"Details"), [this, target = std::weak_ptr(item)] {
                auto current = target.lock();
                if (!current || !current->selected)
                    return;
                auto details = Json::Parse(current->data.Stringify());
                auto metadata = details.GetNamedObject(L"metadata");
                if (!showProcess && metadata.HasKey(L"processPath"))
                    metadata.Remove(L"processPath");
                info(tr(L"Connection Info"), wstring(details.Stringify()));
            }));
        if (stream.HasKey(L"stream_id")) {
            Json args = with(L"id", item->id);
            args.Insert(L"expected", stream);
            add(detail, button(tr(L"Close this connection"), [this, args, target = std::weak_ptr(item)] {
                    auto current = target.lock();
                    if (!current || !current->selected)
                        return;
                    confirm(tr(L"Close connection?"), [this, args, target] {
                        auto pendingTarget = target.lock();
                        if (!pendingTarget || !pendingTarget->selected || !sameStream(object(args, L"expected"), stream))
                            throw hresult_illegal_method_call(tr(L"Network changed"));
                        mutate(L"close_connection", args);
                    });
                }));
        }
    }
    view.rateLabel.Text(wstring(tr(L"Last 30 seconds")) + L"   " + rate(object(row, L"rate"), L"down"));
    view.uploaded.Text(wstring(tr(L"Uploaded")) + L"   " + text(row, L"upload") + L" B");
    view.downloaded.Text(wstring(tr(L"Downloaded")) + L"   " + text(row, L"download") + L" B");
    view.graph.Children().Clear();
    auto samples = array(row, L"history");
    double maxRate = 1;
    for (auto const &point : samples)
        maxRate = std::max(maxRate, point.GetObject().GetNamedNumber(L"down"));
    Media::PointCollection points{nullptr};
    for (auto const &point : samples) {
        auto sample = point.GetObject();
        if (!points || flag(sample, L"start")) {
            Shapes::Polyline line;
            points = Media::PointCollection();
            line.Points(points);
            line.Stroke(Brush(blue()));
            line.StrokeThickness(2);
            view.graph.Children().Append(line);
        }
        points.Append({static_cast<float>(240 - 8 * sample.GetNamedNumber(L"age")),
                       static_cast<float>(65 - 60 * sample.GetNamedNumber(L"down") / maxRate)});
    }
}
void Shell::workspace() {
    if (page != 7 && page != 8) {
        auto actions = stack(10, true);
        add(actions, button(tr(L"Search"), [this] {
                input(tr(L"Search"), query, [this](wstring q) {
                    setSearch(std::move(q));
                    render();
                });
            }));
        if (page == 2) {
            subscriptionInterval(actions);
            add(actions, button(tr(L"Update all"), [this] {
                    if (editing || !ready) {
                        error(tr(L"Service busy or unavailable"));
                        return;
                    }
                    editing = true;
                    call(
                        L"update_all_profiles", Json{},
                        [this](auto const &value) {
                            editing = false;
                            auto result = value.GetObject();
                            auto messageText =
                                wstring(tr(L"Updated subscriptions")) + L"  " + text(result, L"updated") +
                                L"\n" + tr(L"Local profiles skipped") + L"  " + text(result, L"local") +
                                L"\n" + tr(L"Credential cleanup pending") + L"  " +
                                text(result, L"cleanup_pending");
                            for (auto const &failure : result.GetNamedArray(L"failures"))
                                messageText += L"\n" + text(failure.GetObject(), L"name") + L" · " +
                                               text(failure.GetObject(), L"reason");
                            refresh();
                            info(tr(L"Update all"), messageText);
                        },
                        [this] {
                            editing = false;
                            render();
                        });
                }));
            add(actions, button(tr(L"Import from URL"), [this] {
                    input(tr(L"Subscription URL"), L"", [this](wstring value) {
                        auto a = with(L"url", value);
                        a.Insert(L"activate", Value::CreateBooleanValue(true));
                        mutate(L"import_profile_url", a);
                    });
                }));
            add(actions, button(tr(L"Import from text"), [this] {
                    input(
                        tr(L"Profile text"), L"",
                        [this](wstring value) { mutate(L"import_profile_text", with(L"body", value)); },
                        true);
                }));
            add(actions, button(tr(L"Import from file"), [this] {
                    input(tr(L"Profile file path"), L"", [this](wstring value) {
                        auto a = with(L"path", value);
                        a.Insert(L"activate", Value::CreateBooleanValue(true));
                        mutate(L"import_profile_file", a);
                    });
                }));
        }
        if (page == 4) {
            auto action = streamAction(pauseLogs, logStream.HasKey(L"stream_id"));
            auto logAction = action == StreamAction::Resume ? tr(L"Resume") :
                             action == StreamAction::Pause ? tr(L"Pause") : tr(L"Retry");
            add(actions, button(logAction, [this] {
                    if (streamAction(pauseLogs, logStream.HasKey(L"stream_id")) != StreamAction::Pause) {
                        pauseLogs = false;
                        if (connected)
                            startStream(true);
                        else
                            refresh();
                    } else {
                        Json args;
                        args.Insert(L"expected", logStream);
                        call(L"stop_log_stream", args, [this, expected = logStream](auto const &) {
                            if (!sameStream(expected, logStream))
                                return;
                            pauseLogs = true;
                            logStream = Json{};
                            render();
                        });
                    }
                }));
            add(actions, button(tr(L"Copy"), [this] {
                    using namespace winrt::Windows::ApplicationModel::DataTransfer;
                    wstring content;
                    for (auto const &line : logs)
                        content += line.display + L"\r\n";
                    if (content.empty())
                        return;
                    DataPackage package;
                    package.SetText(content);
                    Clipboard::SetContent(package);
                    Clipboard::Flush();
                }));
            add(actions, button(tr(L"Clear"), [this] {
                    logs.clear();
                    render();
                }));
        }
        add(body, actions);
    }
    if ((page == 4 || page == 6) && !query.empty() && !expression)
        add(body, label(tr(L"Plain text search"), 13, false, true));
    wstring profile;
    for (auto const &p : array(profiles, L"profiles"))
        if (flag(p.GetObject(), L"active"))
            profile = text(p.GetObject(), L"id");
    if (page == 1) {
        proxyPage(profile);
    } else if (page == 2) {
        for (auto key : {L"profiles", L"invalid_profiles"})
            for (auto const &value : array(profiles, key)) {
                auto p = value.GetObject();
                auto name = text(p, L"name"), id = text(p, L"id");
                if (!matches(name))
                    continue;
                auto rows = stack();
                add(rows, label(name + L"   " + text(p, L"error"), 16, true));
                auto actions = stack(8, true);
                auto args = with(L"id", id);
                auto select = button(
                    tr(L"Select"), [this, args] { mutate(L"select_profile", args); }, flag(p, L"active"));
                select.IsEnabled(!p.HasKey(L"error") && !flag(p, L"active"));
                add(actions, select);
                if (!p.HasKey(L"error"))
                    add(actions, button(tr(L"Edit"), [this, args] { editProfile(args, L""); }));
                if (text(p, L"source_kind") == L"subscription") {
                    if (!p.HasKey(L"error"))
                        add(actions,
                            button(tr(L"Update"), [this, args] { mutate(L"update_profile", args); }));
                    else
                        add(actions, button(tr(L"Show subscription URL"), [this, args] {
                                call(L"read_profile_source_url", args, [this](auto const &value) {
                                    info(tr(L"Show subscription URL"), wstring(value.GetString()));
                                });
                            }));
                }
                add(actions,
                    button(tr(L"Show in folder"), [this, args] { call(L"reveal_profile", args); }));
                auto edit = button(tr(L"Edit externally"),
                                   [this, args] { call(L"open_profile_externally", args); });
                auto hint = tr(L"Uses your default JSON app, or your text editor if none is set.");
                Automation::AutomationProperties::SetHelpText(edit, hint);
                ToolTipService::SetToolTip(edit, box_value(hstring(hint)));
                add(actions, edit);
                if (!flag(p, L"active") && !flag(p, L"selected"))
                    add(actions, button(tr(L"Delete"), [this, args] {
                            confirm(tr(L"Delete profile?"),
                                    [this, args] { mutate(L"delete_profile", args); });
                        }));
                add(rows, actions);
                if (!p.HasKey(L"error")) {
                    auto sections = stack(8, true);
                    add(sections, button(tr(L"Edit outbounds section"),
                                         [this, args] { editProfile(args, L"outbounds"); }));
                    add(sections,
                        button(tr(L"Edit route section"), [this, args] { editProfile(args, L"route"); }));
                    add(rows, sections);
                    profileActions(rows, p);
                }
                add(body, panel(rows));
            }
    } else if (page == 3) {
        if (profile != providerView.profile || (profile.empty() && !providerView.failed))
            return;
        const auto request = providerView.displayed;
        if (providerView.failed) {
            auto message = wstring(tr(L"Out of date"));
            if (!providerView.lastSuccess.empty())
                message += L" · " + wstring(tr(L"Last successful refresh")) + L" " + providerView.lastSuccess;
            add(body, label(message, 14, true));
            add(body, button(tr(L"Retry"), [this] { refresh(); }));
        }
        // Never relabel cached rows with another profile's identity. A control
        // retained by XAML must still belong to the current completed read.
        auto available = [this, request] {
            return page == 3 && providerView.canSubmit(request, activeProfile());
        };
        if (available()) {
            auto tools = stack(8, true);
            for (auto [title, cmd] :
                 {std::pair{tr(L"Update all"), L"update_all_providers"},
                  std::pair{tr(L"Update proxy providers"), L"update_all_proxy_providers"},
                  std::pair{tr(L"Update rule providers"), L"update_all_rule_providers"},
                  std::pair{tr(L"Check all"), L"health_check_all_proxy_providers"}})
                add(tools, button(title, [this, cmd, profile, available] {
                        if (available())
                            providerBatch(cmd, profile);
                    }));
            add(body, tools);
        }
        for (auto kind : {L"proxy"s, L"rule"s})
            for (auto const &value : array(providers, hstring(kind + L"_providers"))) {
                auto p = value.GetObject();
                auto name = text(p, L"name");
                if (!matches(name))
                    continue;
                auto row = stack(12, true);
                add(row, label(name, 16, true));
                auto extra = object(p, L"extra");
                auto health = text(extra, L"health");
                if (!health.empty())
                    add(row, label(health));
                if (available()) {
                    Json args;
                    args.Insert(L"expected", object(providers, L"selection"));
                    args.Insert(L"name", Value::CreateStringValue(name));
                    add(row, button(tr(L"Update"), [this, args, kind, available] {
                            if (available())
                                mutate(L"update_" + kind + L"_provider", args);
                        }));
                    if (kind == L"proxy")
                        add(row, button(tr(L"Health check"), [this, args, available] {
                                if (available())
                                    mutate(L"health_check_proxy_provider", args);
                            }));
                }
                add(body, panel(row));
            }
    } else if (page == 4) {
        auto levels = stack(8, true);
        for (auto level : {L"all", L"info", L"debug", L"warning", L"error"}) {
            add(levels, choiceButton(level, [this, level] {
                    logLevel = level;
                    firstRow = 0;
                    render();
                }, logLevel == level));
        }
        add(body, levels);
        std::vector<wstring const *> matched;
        for (auto i = logs.rbegin(); i != logs.rend(); ++i)
            if ((logLevel == L"all" || logLevel == i->level) && matches(i->display))
                matched.push_back(&i->display);
        paginate(matched.size());
        for (size_t i = firstRow; i < std::min(matched.size(), firstRow + batchSize); ++i) {
            auto line = label(*matched[i], 13);
            line.IsTextSelectionEnabled(true);
            line.TextWrapping(TextWrapping::Wrap);
            add(body, panel(line, 10));
        }
    } else if (page == 6) {
        std::vector<wstring> matched;
        for (auto const &value : array(rules, L"rules")) {
            auto r = value.GetObject();
            auto payload = text(r, L"payload", text(r, L"value"));
            auto outbound = text(r, L"proxy", text(r, L"outbound"));
            auto s = text(r, L"type") + L"     " + payload + L"     →     " + outbound;
            if (!r.HasKey(L"type") && payload.empty() && outbound.empty())
                s = wstring(r.Stringify());
            if (query.empty() || matches(text(r, L"index") + L" " + s + L" " + text(r, L"hits")))
                matched.push_back(std::move(s));
        }
        paginate(matched.size());
        for (size_t i = firstRow; i < std::min(matched.size(), firstRow + batchSize); ++i) {
            auto line = label(matched[i]);
            line.IsTextSelectionEnabled(true);
            line.TextWrapping(TextWrapping::Wrap);
            add(body, panel(line, 12));
        }
    } else if (page == 7) {
        auto current = object(settings, L"settings");
        auto appearance = stack(12, true);
        add(appearance, label(tr(L"Appearance"), 16, true));
        for (auto [mode, caption] : {std::pair{L"system", tr(L"system")}, std::pair{L"light", tr(L"light")},
                                     std::pair{L"dark", tr(L"dark")}}) {
            auto selected = mode == text(current, L"theme");
            auto option = choiceButton(
                caption, [this, mode] { changePreference(L"theme", Value::CreateStringValue(mode)); },
                selected);
            option.IsEnabled(ready && current.HasKey(L"theme") && !savingPreferences && !editing);
            add(appearance, option);
        }
        add(body, panel(appearance));
        auto languages = stack(9, true);
        add(languages, label(tr(L"Language"), 16, true));
        for (auto [code, caption] : {std::pair{L"system", tr(L"System")},
                                     std::pair{L"zh-Hans", L"简体中文"}, std::pair{L"zh-Hant", L"繁體中文"},
                                     std::pair{L"en", L"English"}, std::pair{L"ja", L"日本語"}}) {
            auto control = choiceButton(
                caption,
                [this, code] { changePreference(L"language", Value::CreateStringValue(code)); },
                text(current, L"language") == code);
            control.IsEnabled(ready && current.HasKey(L"language") && !savingPreferences && !editing);
            add(languages, control);
        }
        add(body, panel(languages));
        add(body, button(tr(L"Startup apps"), [this] { call(L"open_login_items_settings"); }));
        add(body, button(tr(L"Check settings files"), [this] { settingsRepair(); }));
        add(body, button(tr(L"Restore defaults"), [this] {
                confirm(tr(L"Restore defaults?"), [this] { savePreferences(L"reset_settings_snapshot", Json{}); });
            }));
        auto fonts = stack(12, true);
        add(fonts, label(tr(L"Font"), 16, true));
        for (auto name : {L"", L"Segoe UI", L"Consolas"}) {
            auto font = choiceButton(
                *name ? name : tr(L"System"),
                [this, name] { changePreference(L"font_family", Value::CreateStringValue(name)); },
                name == text(current, L"font_family"));
            font.IsEnabled(ready && current.HasKey(L"font_family") && !savingPreferences && !editing);
            add(fonts, font);
        }
        add(body, panel(fonts));
        for (auto [key, title] :
             {std::pair{L"retain_window_bounds", tr(L"Remember window size and position")},
              std::pair{L"silent_start", tr(L"Silent Start")},
              std::pair{L"check_for_updates", tr(L"Check for updates automatically")}}) {
            add(body, panel(toggle(
                                title, flag(current, key),
                                [this, key](bool state) {
                                    changePreference(key, Value::CreateBooleanValue(state));
                                },
                                ready && current.HasKey(key) && !savingPreferences && !editing),
                            10));
        }
        auto session = stack(10);
        add(session, label(tr(L"This session only"), 16, true));
        add(session, toggle(
                         tr(L"Hide timed-out nodes by default"), hideTimeouts,
                         [this](bool on) {
                             hideTimeouts = on;
                             groupTimeouts.clear();
                         },
                         true));
        add(session, toggle(
                         tr(L"Close connections after a node or mode change"), breakOnProxyChange,
                         [this](bool on) { breakOnProxyChange = on; }, true));
        add(session, toggle(
                         tr(L"Show process"), showProcess, [this](bool on) { showProcess = on; }, true));
        add(body, panel(session));
        for (auto [key, title] : {std::pair{L"mainland_china_direct", tr(L"Mainland China direct")},
                                  std::pair{L"dns_leak_protection", tr(L"DNS leak protection")},
                                  std::pair{L"webrtc_leak_protection", tr(L"WebRTC leak protection")},
                                  std::pair{L"tcp_concurrency", tr(L"TCP concurrency")}}) {
            add(body, panel(toggle(
                                title, flag(object(runtime, L"effective"), key),
                                [this, key](bool state) {
                                    auto args = enabled(state);
                                    args.Insert(L"setting", Value::CreateStringValue(key));
                                    mutate(L"set_runtime_switch", args);
                                },
                                ready),
                            10));
        }
        add(body, button(tr(L"Automation"), [this] {
                call(L"read_automation_settings", Json{},
                     [this](IJsonValue const &v) { automationForm(v.GetObject()); });
            }));
        add(body, button(tr(L"DNS lookup"), [this] {
                input(tr(L"Host"), L"", [this](wstring name) {
                    call(L"dns_query", with(L"name", name),
                         [this](auto const &data) { info(L"DNS", wstring(data.Stringify())); });
                });
            }));
        auto flush = button(tr(L"Clear Fake IP cache"), [this] {
            call(L"flush_fake_ip_cache", Json{}, [this](auto const &) {
                if (page == 7)
                    info(tr(L"Clear Fake IP cache"), tr(L"Fake IP cache cleared"));
            });
        });
        flush.IsEnabled(connected && !editing);
        add(body, flush);
        add(body, button(tr(L"Network diagnostics"), [this] {
                call(L"network_diagnostics", Json{}, [this](auto const &data) {
                    info(tr(L"Network diagnostics"), wstring(data.Stringify()));
                });
            }));
        add(body, button(tr(L"Runtime configuration"), [this] {
                call(L"read_runtime_config_text", Json{}, [this](auto const &value) {
                    info(tr(L"Runtime configuration"), wstring(value.GetString()));
                });
            }));
        auto versionButton = button(tr(L"Controller"), [this] {
            call(L"controller_version", Json{},
                 [this](auto const &value) { info(tr(L"Controller"), wstring(value.Stringify())); });
        });
        versionButton.IsEnabled(connected);
        add(body, versionButton);
        add(body, button(tr(L"Review location access"), [this] { call(L"request_wifi_name_access"); }));
        auto maintenance = stack(12, true);
        auto cleanup = button(tr(L"Clean up credentials"), [this] { credentialCleanup(); });
        auto migrate = button(tr(L"Migrate subscription"), [this] { migrateSubscription(); });
        const bool stopped = canSwitch() && !connected;
        cleanup.IsEnabled(stopped);
        migrate.IsEnabled(stopped);
        add(maintenance, cleanup);
        add(maintenance, migrate);
        add(body, panel(maintenance));
        add(body, button(tr(L"Open diagnostic logs"), [this] { call(L"reveal_logs_directory"); }));
    } else if (page == 8) {
        auto row = stack(16);
        add(row, label(L"Clash for Windows", 26, true));
        add(row,
            label(L"0.6.0   ·   Windows x64   ·   WinUI 3   ·   Rust   ·   sing-box", 15, false, true));
        updateControls(row);
        add(row, button(tr(L"Send feedback"), [] {
                ShellExecuteW(nullptr, L"open", L"https://github.com/billlza/cfw-rs/issues", nullptr,
                              nullptr, SW_SHOWNORMAL);
            }));
        auto quitButton = button(tr(L"Quit Clash for Windows"), [this] { quit(); });
        auto help = tray.hWnd ? tr(L"Closing the window keeps the app in the notification area.")
                              : tr(L"Closing the window will quit the app because the tray is unavailable.");
        Automation::AutomationProperties::SetHelpText(quitButton, help);
        ToolTipService::SetToolTip(quitButton, box_value(hstring(help)));
        add(row, quitButton);
        add(row, button(tr(L"Force Quit"),
                        [this] { confirm(tr(L"Force Quit"), [this] { call(L"force_quit_app"); }); }));
        add(body, panel(row, 32));
    }
    if (body.Children().Size() == 2 && page < 7)
        add(body, panel(label(ready ? tr(L"No data") : tr(L"Service not ready"), 15, false, true)));
}
