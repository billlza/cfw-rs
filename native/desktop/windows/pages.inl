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
void Shell::navigate(unsigned target) {
    if (target > 8) {
        error(L"未知页面");
        return;
    }
    if (!selection.empty() && stream.HasKey(L"stream_id")) {
        Json args;
        args.Insert(L"expected", stream);
        call(L"inspect_connection", args);
    }
    page = target;
    selection.clear();
    query.clear();
    reveal = false;
    DWORD value = page | (generalSettings ? 16u : 0u) | (diagnostic ? 32u : 0u);
    auto result =
        RegSetKeyValueW(HKEY_CURRENT_USER, navigationKey, L"Navigation", REG_DWORD, &value, sizeof(value));
    if (result != ERROR_SUCCESS)
        error(L"无法保存页面选择");
    loadPage();
    render();
}
void Shell::info(wstring const &title, wstring const &data) {
    ContentDialog dialog;
    dialog.XamlRoot(root.XamlRoot());
    dialog.Title(box_value(hstring(title)));
    auto block = label(data);
    block.IsTextSelectionEnabled(true);
    block.TextWrapping(TextWrapping::Wrap);
    ScrollViewer box;
    box.Content(block);
    box.MaxHeight(420);
    dialog.Content(box);
    dialog.CloseButtonText(L"关闭");
    dialog.ShowAsync();
}
void Shell::confirm(wstring const &title, Action const &success) {
    ContentDialog dialog;
    dialog.XamlRoot(root.XamlRoot());
    dialog.Title(box_value(hstring(title)));
    dialog.PrimaryButtonText(L"确认");
    dialog.CloseButtonText(L"取消");
    dialog.PrimaryButtonClick([success](auto &&, auto &&) { success(); });
    dialog.ShowAsync();
}
void Shell::input(wstring const &title, wstring const &initial, std::function<void(wstring)> const &save,
                  bool multiline) {
    ContentDialog dialog;
    dialog.XamlRoot(root.XamlRoot());
    dialog.Title(box_value(hstring(title)));
    TextBox box;
    box.Text(initial);
    box.AcceptsReturn(multiline);
    box.TextWrapping(TextWrapping::Wrap);
    if (multiline) {
        box.MinHeight(220);
        box.MaxHeight(420);
    }
    dialog.Content(box);
    dialog.PrimaryButtonText(L"应用");
    dialog.CloseButtonText(L"取消");
    dialog.PrimaryButtonClick([this, save, box](auto &&, ContentDialogButtonClickEventArgs const &ev) {
        try {
            save(wstring(box.Text()));
        } catch (hresult_error const &e) {
            ev.Cancel(true);
            error(e.message());
        }
    });
    dialog.ShowAsync();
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
            points.Append({static_cast<float>(x),
                           static_cast<float>(102 + 31 * sin(0.022 * x + 2.6 + i * 0.055) + i * 1.5)});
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
    auto tail = ellipse(26, 72, 30, 25, rgb(0, 0));
    tail.Stroke(Brush(fur));
    tail.StrokeThickness(5);
    ellipse(35, 77, 31, 21, fur);
    for (double x : {59., 81.})
        ellipse(x, 65, 7, 7, dark ? rgb(0x12315b) : rgb(0xffffff));
    ellipse(22, 21, 18, 10, rgb(0xffffff, 198));
    position(ocean, sphere, 139, 3);
    if (!connected)
        sphere.Opacity(0.52);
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
    auto samples = array(frame, L"history");
    double peak = 1;
    for (auto const &item : samples) {
        auto row = item.GetObject();
        peak = std::max({peak, row.GetNamedNumber(L"up"), row.GetNamedNumber(L"down")});
    }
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
            double x = (1 - row.GetNamedNumber(L"age") / 60) * std::max(250., chart.ActualWidth());
            double y = 107 - 100 * row.GetNamedNumber(key) / peak;
            points.Append({static_cast<float>(x), static_cast<float>(y)});
        }
    }
}
void Shell::overview() {
    auto hero = stack(6);
    auto left = stack(12);
    add(left, label(wstring(status.Text()), 15, true));
    wstring node = L"选择节点", profile = L"未选择配置文件";
    auto groups = array(object(controller, L"proxies"), L"groups");
    if (groups.Size()) {
        auto group = groups.GetAt(0).GetObject();
        node = text(group, L"now", L"未提供");
        if (groups.Size() > 1)
            node = text(group, L"name") + L" · " + node;
    }
    for (auto const &row : array(profiles, L"profiles"))
        if (flag(row.GetObject(), L"active"))
            profile = text(row.GetObject(), L"name");
    auto choose = button(node + L"  ﹀", [this] { navigate(1); });
    choose.FontSize(26);
    choose.MaxWidth(310);
    add(left, choose);
    add(left, label(profile, 14, false, true));
    add(hero, columns(left, orb(), 326));
    auto controls = stack(7, true);
    auto caps = object(engine, L"capabilities");
    auto mode = text(object(controller, L"config"), L"mode");
    for (auto pair :
         {std::pair{L"全局", L"global"}, std::pair{L"规则", L"rule"}, std::pair{L"直连", L"direct"}}) {
        auto entry = button(
            pair.first, [this, pair] { mutate(L"set_proxy_mode", with(L"mode", pair.second)); },
            _wcsicmp(pair.second, mode.c_str()) == 0);
        entry.IsEnabled(connected);
        add(controls, entry);
    }
    add(controls,
        toggle(
            L"系统代理", proxy, [this](bool v) { mutate(L"set_system_proxy_enabled", enabled(v)); },
            canSwitch() && flag(caps, L"system_proxy") && (!tunnel || flag(caps, L"tunnel_system_proxy"))));
    add(controls,
        toggle(
            L"TUN 模式", tunnel, [this](bool v) { mutate(L"set_tun_enabled", enabled(v)); },
            canSwitch() && flag(caps, L"tunnel") && (!proxy || flag(caps, L"tunnel_system_proxy"))));
    add(hero, controls);
    add(body, panel(hero, 14));
    auto traffic = stack(16);
    add(traffic, label(L"实时流量                        最近 60 秒", 16, true));
    auto values = stack(20, true);
    readDown = label(L"", 20, true);
    readUp = label(L"", 20, true);
    readDown.Foreground(Brush(blue()));
    readUp.Foreground(Brush(rgb(0x0aafac)));
    add(values, readDown);
    add(values, readUp);
    add(traffic, values);
    chart = Canvas();
    chart.Height(113);
    add(traffic, chart);
    auto services = stack(10);
    add(services, button(L"服务状态    ›", [this] {
            diagnostic = true;
            navigate(5);
        }));
    for (auto name : {L"Claude", L"ChatGPT", L"Anthropic", L"Cloudflare"}) {
        wstring ms = L"—";
        for (auto const &item : array(report, L"services")) {
            auto service = item.GetObject();
            if (text(service, L"name") != name)
                continue;
            auto response = object(service, L"response"), v = object(response, L"value");
            ms =
                v.HasKey(L"elapsed_ms") ? text(v, L"elapsed_ms") + L" ms" : text(response, L"reason", L"—");
            if (text(v, L"http_status") == L"429")
                ms = L"限流 " + ms;
        }
        add(services, columns(label(name, 14, true), label(ms, 13, false, true), 102));
    }
    add(services, label(stale                        ? L"结果已过期"
                        : report.HasKey(L"services") ? L"最近一次检测 · HTTP 响应耗时"
                                                     : L"尚未检测",
                        12, false, true));
    if (root.ActualWidth() > 0 && root.ActualWidth() < 1000) {
        add(body, panel(traffic));
        add(body, panel(services));
    } else
        add(body, columns(panel(traffic), panel(services), 283));
    count = label(L"", 15, true);
    add(body, panel(columns(count,
                            button(L"查看连接路径  ›",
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
    auto edit = [this] {
        input(
            L"网络设置", wstring(object(runtime, L"settings").Stringify()),
            [this](wstring const &s) {
                Json args, basis;
                args.Insert(L"settings", Json::Parse(s));
                args.Insert(L"revision", field(runtime, L"revision"));
                for (auto k : {L"in_force", L"saved_ipv6_dns_enabled"})
                    basis.Insert(k, field(runtime, k));
                args.Insert(L"basis", basis);
                mutate(L"write_runtime_settings_snapshot", args);
            },
            true);
    };
    row(L"端口", button(text(effective, L"mixed_port", L"—"), edit));
    row(L"允许局域网", button(L"访问范围…", edit));
    row(L"日志级别", button(text(effective, L"log_level", L"—"), edit));
    row(L"IPv6 DNS", toggle(
                         L"IPv6", flag(effective, L"ipv6_dns_enabled"),
                         [this](bool v) {
                             auto a = enabled(v);
                             a.Insert(L"setting", Value::CreateStringValue(L"ipv6_dns_enabled"));
                             mutate(L"set_runtime_switch", a);
                         },
                         ready));
    auto core =
        button(connected ? L"停止" : L"启动", [this] { mutate(L"set_core_enabled", enabled(!connected)); });
    core.IsEnabled(canSwitch() && (connected || flag(caps, L"local_proxy")));
    row(L"引擎", core);
    row(L"TUN MTU", button(text(effective, L"tunnel_mtu", L"—"), edit));
    row(L"主目录", button(L"打开", [this] { call(L"reveal_home_directory"); }));
    row(L"GeoIP 数据库", button(L"更新", [this] { mutate(L"update_geoip_database"); }));
    row(L"TUN 模式", toggle(
                         L"TUN", tunnel, [this](bool v) { mutate(L"set_tun_enabled", enabled(v)); },
                         canSwitch() && flag(caps, L"tunnel")));
    row(L"Mixin", label(L"不可用", 13, false, true));
    row(L"系统代理",
        toggle(
            L"系统代理", proxy, [this](bool v) { mutate(L"set_system_proxy_enabled", enabled(v)); },
            canSwitch() && flag(caps, L"system_proxy")));
    row(L"随 Windows 启动",
        toggle(
            L"开机启动", flag(object(settings, L"settings"), L"launch_at_login"),
            [this](bool v) { mutate(L"set_launch_at_login_enabled", enabled(v)); }, ready));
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
    render();
    auto args = with(L"request_id", checkId);
    if (command == L"connection_ip_information")
        args.Insert(L"ip", field(object(object(report, L"routed_egress"), L"value"), L"ip"));
    checkedProbe(command, args);
}
void Shell::diagnostics() {
    auto actions = stack(10, true);
    add(actions, label(stale ? L"服务状态 · 已过期" : L"服务状态", 17, true));
    add(actions, button(reveal ? L"隐藏 IP" : L"显示 IP", [this] {
            reveal = !reveal;
            render();
        }));
    auto probe =
        button(checking ? L"取消检测" : L"重新检测", [this] { check(L"connection_diagnostics"); }, true);
    probe.IsEnabled(ready);
    add(actions, probe);
    add(body, actions);
    auto path = [this](hstring const &key, wstring const &title) {
        auto values = stack();
        auto r = object(report, key), v = object(r, L"value");
        add(values, label(title, 14, false, true));
        add(values,
            label(checking ? L"检测中…" : text(v, L"country", L"—") + L"   " + text(v, L"colo"), 20, true));
        add(values, label(v.HasKey(L"ip") ? (reveal ? text(v, L"ip") : L"IP 已隐藏")
                                          : text(r, L"reason", L"尚未检测")));
        return panel(values);
    };
    add(body,
        columns(path(L"system_egress", L"系统请求路径"), path(L"routed_egress", L"代理请求路径"), 310));
    auto families = stack(20, true);
    for (auto key : {L"ipv4", L"ipv6"}) {
        auto r = object(report, key);
        auto detail =
            r.HasKey(L"value") ? (reveal ? text(r, L"value") : L"已隐藏") : text(r, L"reason", L"—");
        add(families, label(wstring(key) + L" · " + detail));
    }
    add(body, families);
    auto list = stack(16);
    add(list, label(L"服务                            HTTP 响应               服务出口                     "
                    L" HTTP 耗时",
                    13, false, true));
    for (auto const &item : array(report, L"services")) {
        auto service = item.GetObject(), r = object(service, L"response"), v = object(r, L"value"),
             e = object(service, L"egress");
        auto code = text(v, L"http_status", L"");
        auto verdict = code == L"429"           ? L"限流 "
                       : code == L"401"         ? L"需要认证 "
                       : code == L"403"         ? L"拒绝访问 "
                       : code.starts_with(L"2") ? L"可达 "
                       : code.starts_with(L"3") ? L"重定向 "
                                                : L"";
        auto exitIP = object(e, L"value");
        auto address = exitIP.HasKey(L"ip") ? (reveal ? text(exitIP, L"ip") : L"已隐藏")
                                            : text(e, L"reason", L"未提供");
        auto row = stack(30, true);
        auto name = label(text(service, L"name"), 15, true);
        name.Width(140);
        add(row, name);
        if (checking)
            add(row, label(L"等待报告"));
        else {
            auto http = label(code.empty() ? text(r, L"reason") : verdict + code);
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
        add(list, label(checking ? L"等待报告" : L"尚未检测"));
    add(body, panel(list));
    auto note = label(L"手动检测将访问 Cloudflare、ipify、Claude、ChatGPT、Anthropic。系统请求也可能经过 "
                      L"VPN 或 TUN。DNS 使用 bash.ws，UDP 使用 Cloudflare STUN。",
                      12, false, true);
    note.TextWrapping(TextWrapping::Wrap);
    add(body, note);
    auto tools = stack(14, true);
    auto ip = button(L"IP 信息", [this] {
        confirm(L"将这个出口地址发送至 IPQuery？", [this] { check(L"connection_ip_information"); });
    });
    ip.IsEnabled(!stale && object(object(report, L"routed_egress"), L"value").HasKey(L"ip"));
    add(tools, ip);
    add(tools, button(L"检测 DNS", [this] { check(L"connection_dns_check"); }));
    add(tools, button(L"检测 UDP", [this] { check(L"connection_udp_check"); }));
    for (auto const &tool : tools.Children()) {
        auto b = tool.as<Button>();
        b.IsEnabled(b.IsEnabled() && ready && !checking);
    }
    add(body, tools);
    showProbe();
}
void Shell::connections() {
    auto actions = stack(8, true);
    add(actions, label(L"实时连接  " + text(frame, L"count", L"—"), 18, true));
    add(actions, button(paused ? L"继续" : L"暂停", [this] {
            if (paused) {
                paused = false;
                refresh();
            } else if (stream.HasKey(L"stream_id")) {
                Json args;
                args.Insert(L"expected", stream);
                call(L"stop_connections_stream", args, [this](auto const &) {
                    paused = true;
                    stream = Json{};
                    render();
                });
            }
        }));
    add(actions, button(L"搜索", [this] {
            input(L"搜索域名、进程或规则", query, [this](wstring q) {
                query = q;
                render();
            });
        }));
    if (stream.HasKey(L"stream_id")) {
        Json args;
        args.Insert(L"expected", stream);
        add(actions, button(L"关闭全部", [this, args] {
                confirm(L"关闭所有连接？", [this, args] { mutate(L"close_all_connections", args); });
            }));
    }
    add(body, actions);
    auto list = stack(6), detail = stack(10);
    for (auto const &value : array(frame, L"connections")) {
        auto row = value.GetObject(), meta = object(row, L"metadata");
        auto process = text(meta, L"processPath");
        auto name = process.substr(process.find_last_of(L"\\/") + 1);
        auto host = text(meta, L"host");
        if (host.empty())
            host = text(meta, L"destinationIP", L"—");
        auto id = text(row, L"id");
        if (!query.empty() && (name + host + text(row, L"rule")).find(query) == wstring::npos)
            continue;
        auto b = button(
            name + L"  " + host + L"    ↓ " + rate(object(row, L"rate"), L"down"),
            [this, id] {
                selection = id;
                if (stream.HasKey(L"stream_id")) {
                    auto request = with(L"id", id);
                    request.Insert(L"expected", stream);
                    call(L"inspect_connection", request);
                }
                render();
            },
            selection == id);
        b.HorizontalAlignment(HorizontalAlignment::Stretch);
        b.Height(54);
        add(list, b);
        if (id == selection && !id.empty()) {
            add(detail, label(L"连接路径", 18, true));
            add(detail, label(name.empty() ? L"未提供" : name));
            add(detail, label(host));
            add(detail, label(L"命中规则   " + text(row, L"rule", L"—")));
            for (auto const &chain : array(row, L"chains"))
                add(detail, label(L"↓   " + wstring(chain.GetString()), 15, true));
            add(detail, label(L"最近 30 秒 · " + rate(object(row, L"rate"), L"down")));
            auto samples = array(row, L"history");
            double maxRate = 1;
            for (auto const &point : samples)
                maxRate = std::max(maxRate, point.GetObject().GetNamedNumber(L"down"));
            Canvas plotArea;
            plotArea.Height(70);
            Media::PointCollection points{nullptr};
            for (auto const &point : samples) {
                auto sample = point.GetObject();
                if (!points || flag(sample, L"start")) {
                    Shapes::Polyline line;
                    points = Media::PointCollection();
                    line.Points(points);
                    line.Stroke(Brush(blue()));
                    line.StrokeThickness(2);
                    plotArea.Children().Append(line);
                }
                points.Append({static_cast<float>(240 - 8 * sample.GetNamedNumber(L"age")),
                               static_cast<float>(65 - 60 * sample.GetNamedNumber(L"down") / maxRate)});
            }
            add(detail, plotArea);
            add(detail, label(L"上传   " + text(row, L"upload") + L" B"));
            add(detail, label(L"下载   " + text(row, L"download") + L" B"));
            add(detail, button(L"详情", [this, row] { info(L"连接详情", wstring(row.Stringify())); }));
            Json args = with(L"id", id);
            args.Insert(L"expected", stream);
            add(detail, button(L"关闭此连接", [this, args] {
                    confirm(L"关闭此连接？", [this, args] { mutate(L"close_connection", args); });
                }));
        }
    }
    if (list.Children().Size() == 0)
        add(list, label(paused ? L"已暂停" : L"暂无连接", 14, false, true));
    if (detail.Children().Size())
        add(body, columns(panel(list), panel(detail), 290));
    else
        add(body, panel(list));
}
void Shell::workspace() {
    if (page != 7 && page != 8) {
        auto actions = stack(10, true);
        add(actions, button(L"搜索", [this] {
                input(L"搜索", query, [this](wstring q) {
                    query = q;
                    render();
                });
            }));
        if (page == 2) {
            add(actions, button(L"从 URL 导入", [this] {
                    input(L"订阅地址", L"", [this](wstring value) {
                        auto a = with(L"url", value);
                        a.Insert(L"activate", Value::CreateBooleanValue(false));
                        mutate(L"import_profile_url", a);
                    });
                }));
            add(actions, button(L"从文本导入", [this] {
                    input(
                        L"配置文本", L"",
                        [this](wstring value) { mutate(L"import_profile_text", with(L"body", value)); },
                        true);
                }));
            add(actions, button(L"从文件导入", [this] {
                    input(L"配置文件路径", L"", [this](wstring value) {
                        auto a = with(L"path", value);
                        a.Insert(L"activate", Value::CreateBooleanValue(false));
                        mutate(L"import_profile_file", a);
                    });
                }));
        }
        if (page == 4) {
            add(actions, button(pauseLogs ? L"继续" : L"暂停", [this] {
                    if (pauseLogs) {
                        pauseLogs = false;
                        refresh();
                    } else if (logStream.HasKey(L"stream_id")) {
                        Json args;
                        args.Insert(L"expected", logStream);
                        call(L"stop_log_stream", args, [this](auto const &) {
                            pauseLogs = true;
                            logStream = Json{};
                            render();
                        });
                    }
                }));
            add(actions, button(L"清空", [this] {
                    logs.clear();
                    render();
                }));
        }
        add(body, actions);
    }
    auto match = [this](wstring const &s) { return query.empty() || s.find(query) != wstring::npos; };
    wstring profile;
    for (auto const &p : array(profiles, L"profiles"))
        if (flag(p.GetObject(), L"active"))
            profile = text(p.GetObject(), L"id");
    if (page == 1) {
        for (auto const &value : array(object(controller, L"proxies"), L"groups")) {
            auto group = value.GetObject();
            auto name = text(group, L"name");
            auto rows = stack();
            add(rows, label(name, 16, true));
            for (auto const &node : array(group, L"options")) {
                auto option = wstring(node.GetString());
                if (!match(option))
                    continue;
                auto args = with(L"group", name);
                args.Insert(L"proxy", node);
                if (!profile.empty())
                    args.Insert(L"profile_id", Value::CreateStringValue(profile));
                auto b = button(
                    option, [this, args] { mutate(L"select_proxy", args); }, text(group, L"now") == option);
                b.IsEnabled(_wcsicmp(text(group, L"kind").c_str(), L"selector") == 0);
                add(rows, b);
            }
            add(rows, button(L"测试延迟", [this, group, profile] {
                    Json args;
                    if (!profile.empty())
                        args.Insert(L"profile_id", Value::CreateStringValue(profile));
                    args.Insert(L"proxies", array(group, L"options"));
                    call(L"test_proxy_delays", args,
                         [this](auto const &data) { info(L"节点延迟", wstring(data.Stringify())); });
                }));
            add(body, panel(rows));
        }
    } else if (page == 2) {
        for (auto key : {L"profiles", L"invalid_profiles"})
            for (auto const &value : array(profiles, key)) {
                auto p = value.GetObject();
                auto name = text(p, L"name"), id = text(p, L"id");
                if (!match(name))
                    continue;
                auto rows = stack();
                add(rows, label(name + L"   " + text(p, L"error"), 16, true));
                auto actions = stack(8, true);
                auto args = with(L"id", id);
                auto select =
                    button(L"选择", [this, args] { mutate(L"select_profile", args); }, flag(p, L"active"));
                select.IsEnabled(!p.HasKey(L"error") && !flag(p, L"active"));
                add(actions, select);
                add(actions, button(L"编辑", [this, args] {
                        call(L"read_profile_text", args, [this, args](IJsonValue const &data) {
                            auto doc = data.GetObject();
                            input(
                                text(doc, L"name"), text(doc, L"body"),
                                [this, args, doc](wstring content) {
                                    auto out = with(L"body", content);
                                    out.Insert(L"expected_digest", field(doc, L"digest"));
                                    out.Insert(L"id", field(args, L"id"));
                                    mutate(L"save_profile_text", out);
                                },
                                true);
                        });
                    }));
                add(actions, button(L"更新", [this, args] { mutate(L"update_profile", args); }));
                add(actions, button(L"在文件夹中显示", [this, args] { call(L"reveal_profile", args); }));
                add(actions, button(L"外部编辑", [this, args] { call(L"open_profile_externally", args); }));
                if (!flag(p, L"active") && !flag(p, L"selected"))
                    add(actions, button(L"删除", [this, args] {
                            confirm(L"删除配置文件？", [this, args] { mutate(L"delete_profile", args); });
                        }));
                add(rows, actions);
                if (!p.HasKey(L"error"))
                    profileActions(rows, p);
                add(body, panel(rows));
            }
    } else if (page == 3) {
        if (!profile.empty()) {
            auto tools = stack(8, true);
            for (auto [title, cmd] : {std::pair{L"全部更新", L"update_all_providers"},
                                      std::pair{L"更新代理", L"update_all_proxy_providers"},
                                      std::pair{L"更新规则", L"update_all_rule_providers"},
                                      std::pair{L"全部健康检查", L"health_check_all_proxy_providers"}})
                add(tools, button(title, [this, cmd, profile] {
                        mutate(cmd, with(L"expected_profile_id", profile));
                    }));
            add(body, tools);
        }
        for (auto kind : {L"proxy"s, L"rule"s})
            for (auto const &value : array(providers, hstring(kind + L"_providers"))) {
                auto p = value.GetObject();
                auto name = text(p, L"name");
                if (!match(name))
                    continue;
                auto row = stack(12, true);
                add(row, label(name, 16, true));
                auto args = with(L"expected_profile_id", profile);
                args.Insert(L"name", Value::CreateStringValue(name));
                add(row, button(L"更新",
                                [this, args, kind] { mutate(L"update_" + kind + L"_provider", args); }));
                if (kind == L"proxy")
                    add(row, button(L"健康检查",
                                    [this, args] { mutate(L"health_check_proxy_provider", args); }));
                add(body, panel(row));
            }
    } else if (page == 4) {
        for (auto i = logs.rbegin(); i != logs.rend(); ++i)
            if (match(*i))
                add(body, panel(label(*i, 13), 10));
    } else if (page == 6) {
        for (auto const &value : array(rules, L"rules")) {
            auto r = value.GetObject();
            auto s = text(r, L"type") + L"     " + text(r, L"payload") + L"     →     " + text(r, L"proxy");
            if (match(s))
                add(body, panel(label(s), 12));
        }
    } else if (page == 7) {
        auto current = object(settings, L"settings");
        auto appearance = stack(12, true);
        add(appearance, label(L"外观", 16, true));
        for (auto mode : {L"system", L"light", L"dark"}) {
            add(appearance, button(
                                mode,
                                [this, mode, current] {
                                    auto updated = Json::Parse(current.Stringify());
                                    updated.Insert(L"theme", Value::CreateStringValue(mode));
                                    Json args;
                                    args.Insert(L"settings", updated);
                                    call(L"write_settings_snapshot", args, [this](IJsonValue const &v) {
                                        settings = v.GetObject();
                                        refresh();
                                    });
                                },
                                mode == text(current, L"theme")));
        }
        add(body, panel(appearance));
        auto fonts = stack(12, true);
        add(fonts, label(L"字体", 16, true));
        for (auto name : {L"", L"Segoe UI", L"Consolas"}) {
            add(fonts, button(
                           *name ? name : L"系统",
                           [this, current, name] {
                               auto updated = Json::Parse(current.Stringify());
                               updated.Insert(L"font_family", Value::CreateStringValue(name));
                               Json args;
                               args.Insert(L"settings", updated);
                               mutate(L"write_settings_snapshot", args);
                           },
                           name == text(current, L"font_family")));
        }
        add(body, panel(fonts));
        for (auto [key, title] :
             {std::pair{L"retain_window_bounds", L"记住窗口大小与位置"},
              std::pair{L"silent_start", L"静默启动"}, std::pair{L"check_for_updates", L"自动检查更新"}}) {
            add(body, panel(toggle(
                                title, flag(current, key),
                                [this, key, current](bool state) {
                                    auto update = Json::Parse(current.Stringify());
                                    update.Insert(key, Value::CreateBooleanValue(state));
                                    Json a;
                                    a.Insert(L"settings", update);
                                    mutate(L"write_settings_snapshot", a);
                                },
                                ready),
                            10));
        }
        for (auto [key, title] : {std::pair{L"mainland_china_direct", L"中国大陆直连"},
                                  std::pair{L"dns_leak_protection", L"防止 DNS 泄漏"},
                                  std::pair{L"webrtc_leak_protection", L"防止 WebRTC 泄漏"},
                                  std::pair{L"tcp_concurrency", L"TCP 并发"}}) {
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
        add(body, button(L"快捷键和网络规则", [this] {
                call(L"read_automation_settings", Json{}, [this](IJsonValue const &v) {
                    auto doc = v.GetObject();
                    input(
                        L"自动化", wstring(object(doc, L"settings").Stringify()),
                        [this, doc](wstring s) {
                            Json a;
                            a.Insert(L"revision", field(doc, L"revision"));
                            a.Insert(L"settings", Json::Parse(s));
                            mutate(L"write_automation_settings", a);
                        },
                        true);
                });
            }));
        add(body, button(L"查询 DNS", [this] {
                input(L"域名", L"", [this](wstring name) {
                    call(L"dns_query", with(L"name", name),
                         [this](auto const &data) { info(L"DNS", wstring(data.Stringify())); });
                });
            }));
        add(body, button(L"清除 DNS 缓存", [this] { mutate(L"flush_fake_ip_cache"); }));
        add(body, button(L"网络诊断", [this] {
                call(L"network_diagnostics", Json{},
                     [this](auto const &data) { info(L"网络诊断", wstring(data.Stringify())); });
            }));
        add(body, button(L"打开诊断日志", [this] { call(L"reveal_logs_directory"); }));
    } else if (page == 8) {
        auto row = stack(16);
        add(row, label(L"Clash for Windows", 26, true));
        add(row,
            label(L"0.6.0   ·   Windows x64   ·   WinUI 3   ·   Rust   ·   sing-box", 15, false, true));
        updateControls(row);
        add(row, button(L"反馈", [] {
                ShellExecuteW(nullptr, L"open", L"https://github.com/billlza/cfw-rs/issues", nullptr,
                              nullptr, SW_SHOWNORMAL);
            }));
        add(row, button(L"退出 Clash for Windows", [this] { quit(); }));
        add(body, panel(row, 32));
    }
    if (body.Children().Size() == 2 && page < 7)
        add(body, panel(label(ready ? L"暂无数据" : L"服务未就绪", 15, false, true)));
}
