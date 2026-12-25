// All interactions here keep the Rust command boundary and its identity checks.
void Shell::checkedProbe(wstring const &command, Json const &args) {
    auto generation = networkGeneration;
    auto failed = [this] {
        checking = false;
        render();
    };
    if (command == L"connection_udp_check")
        udpResult = Json{};
    else if (command != L"connection_diagnostics")
        probeResult = Json{};
    call(
        L"connection_network_revision", Json{},
        [this, command, args, generation, failed](IJsonValue const &first) {
            auto baseline = first.GetNumber();
            if (generation != networkGeneration || (revision && *revision != baseline)) {
                invalidate();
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
                                } else if (command == L"connection_udp_check")
                                    udpResult = value.GetObject();
                                else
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
    if (!probeResult.Size() && !udpResult.Size())
        return;
    auto rows = stack(10);
    auto display = [this](Json const &v, hstring const &key) {
        if (!v.HasKey(key))
            return text(v, L"reason", L"—");
        return reveal ? text(v, key) : tr(L"Hidden");
    };
    if (udpResult.Size()) {
        unsigned seen = 0, matched = 0;
        bool different = false, timedOut = false;
        for (auto family : {L"ipv4", L"ipv6"}) {
            auto item = object(udpResult, family);
            add(rows, label(wstring(L"UDP ") + family + L"   " + display(item, L"value")));
            timedOut |= text(item, L"reason") == L"udp_timeout";
            auto observed = text(item, L"value");
            if (observed.empty())
                continue;
            ++seen;
            auto reference = text(object(report, family), L"value");
            if (!stale && !reference.empty()) {
                if (observed != reference)
                    different = true;
                else
                    ++matched;
            }
        }
        auto verdict = label(
            different ? tr(L"Different UDP and HTTPS exits observed. Review your routing and TUN settings.")
            : !seen   ? tr(L"No public UDP candidate was observed; this does not prove protection.")
            : seen != matched ? tr(L"No comparable HTTPS result; run connectivity checks first.")
            : matched == 2    ? tr(L"Observed UDP and HTTPS exits match.")
                              : tr(L"The UDP addresses gathered so far match the HTTPS exits."));
        verdict.TextWrapping(TextWrapping::Wrap);
        add(rows, verdict);
        if (timedOut)
            add(rows, label(tr(L"UDP check timed out. Verification is incomplete.")));
    }
    if (probeResult.HasKey(L"resolvers")) {
        add(rows,
            label(wstring(tr(L"Lookup failures")) + L"   " + text(probeResult, L"lookup_failures", L"—"),
                  15, true));
        for (auto const &v : array(probeResult, L"resolvers")) {
            auto r = v.GetObject();
            add(rows, label(display(r, L"ip") + L"    " + text(r, L"country") + L"    " + text(r, L"asn")));
        }
    } else if (probeResult.Size()) {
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
    auto request = controllerReads.begin();
    call(L"read_profile_text", with(L"id", id), [this, generation, id, request](IJsonValue const &value) {
        if (connected || generation != networkGeneration || !controllerReads.accepts(request))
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
        if (savedDigest != text(doc, L"digest")) {
            stopLatency = true;
            latencies.clear();
            savedDigest = text(doc, L"digest");
        }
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
        if (!groups.Size()) {
            Array nodes;
            for (auto const &v : array(source, L"outbounds"))
                nodes.Append(v.GetObject().GetNamedValue(L"tag"));
            auto section = with(L"name", tr(L"Configured nodes"));
            section.Insert(L"kind", Value::CreateStringValue(L"readonly"));
            section.Insert(L"options", nodes);
            groups.Append(section);
        }
        proxies.Insert(L"groups", groups);
        controller = Json{};
        controller.Insert(L"proxies", proxies);
        rules = object(source, L"route");
        render();
    });
}
void Shell::credentials(wstring const &id, Json const &form) {
    auto digest = form.GetNamedString(L"profile_digest");
    auto entries = form.GetNamedArray(L"entries");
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
        [this, id, digest, entries, inputs, clear] {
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
            args.Insert(L"expected_digest", Value::CreateStringValue(digest));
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
// Select the requested section in the original text. Keep a rejected
// draft open until the user cancels or Rust accepts a digest-checked save.
void Shell::editProfile(Json const &args, wstring section) {
    auto request = editorReads.begin();
    call(L"read_profile_text", args, [this, args, section, request](auto const &value) {
        if (page != 2 || !editorReads.accepts(request))
            return;
        auto doc = value.GetObject();
        if (doc.GetNamedString(L"id") != args.GetNamedString(L"id"))
            throw hresult_invalid_argument(tr(L"Invalid response ID"));
        auto digest = doc.GetNamedString(L"digest");
        auto bodyText = wstring(doc.GetNamedString(L"body"));
        TextBox box;
        box.Text(bodyText);
        box.AcceptsReturn(true);
        box.TextWrapping(TextWrapping::Wrap);
        box.MinHeight(220);
        box.MaxHeight(365);
        Automation::AutomationProperties::SetName(box, tr(L"Profile text"));
        present(text(doc, L"name"), box, tr(L"Apply"), {}, {},
                [this, args, digest, box](TextBlock const &validation) {
                    if (!ready || editing) {
                        validation.Text(tr(L"Service busy or unavailable"));
                        validation.Visibility(Visibility::Visible);
                        return;
                    }
                    auto out = with(L"body", box.Text());
                    out.Insert(L"id", field(args, L"id"));
                    out.Insert(L"expected_digest", Value::CreateStringValue(digest));
                    savingSheet = true;
                    box.IsReadOnly(true);
                    validation.Visibility(Visibility::Collapsed);
                    auto rejected = [this, box, validation] {
                        savingSheet = false;
                        box.IsReadOnly(false);
                        validation.Text(warning.Text());
                        validation.Visibility(Visibility::Visible);
                        box.Focus(FocusState::Programmatic);
                    };
                    try {
                        call(
                            L"save_profile_text", out,
                            [this](auto const &) {
                                savingSheet = false;
                                dismissSheet();
                                refresh();
                            },
                            rejected);
                    } catch (...) {
                        savingSheet = false;
                        box.IsReadOnly(false);
                        throw;
                    }
                });
        if (!section.empty()) {
            if (auto range = rootMemberRange(bodyText, section))
                box.Select(static_cast<int32_t>(range->first), static_cast<int32_t>(range->second));
            else {
                error(tr(L"Section not found"));
            }
        }
    });
}

void Shell::profileActions(StackPanel const &rows, Json const &p) {
    auto actions = stack(8, true);
    auto name = text(p, L"name"), id = text(p, L"id");
    auto args = with(L"id", id);
    add(actions, button(tr(L"Credentials"), [this, args, id] {
            auto request = editorReads.begin();
            call(L"profile_credential_presence", args, [this, id, request](auto const &value) {
                if (page == 2 && editorReads.accepts(request))
                    credentials(id, value.GetObject());
            });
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
                if (editing || !ready)
                    throw hresult_illegal_method_call(tr(L"Service busy or unavailable"));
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
        add(actions, button(tr(L"Change subscription URL"), [this, args] {
                auto request = editorReads.begin();
                call(L"read_profile_text", args, [this, args, request](auto const &value) {
                    if (page != 2 || !editorReads.accepts(request))
                        return;
                    auto doc = value.GetObject();
                    if (doc.GetNamedString(L"id") != args.GetNamedString(L"id"))
                        throw hresult_invalid_argument(tr(L"Invalid response ID"));
                    auto sourceRevision = doc.GetNamedObject(L"source_revision");
                    if (field(doc, L"source_url").ValueType() == Kind::Null)
                        throw hresult_illegal_method_call(tr(L"No active subscription"));
                    input(tr(L"Subscription URL"), wstring(doc.GetNamedString(L"source_url")),
                          [this, args, sourceRevision](wstring url) {
                              if (editing || !ready)
                                  throw hresult_illegal_method_call(tr(L"Service busy or unavailable"));
                              auto out = with(L"url", url);
                              out.Insert(L"id", field(args, L"id"));
                              out.Insert(L"source_revision", sourceRevision);
                              mutate(L"update_profile_info", out);
                          });
                });
            }));
    }
    if (flag(p, L"active"))
        add(actions, button(tr(L"Reapply"), [this] { mutate(L"apply_active_profile"); }));
    add(rows, actions);
}
void Shell::providerBatch(wstring const &command, wstring const &profile) {
    if (!ready || editing) {
        error(tr(L"Service busy or unavailable"));
        return;
    }
    Json args;
    args.Insert(L"expected", object(providers, L"selection"));
    editing = true;
    call(
        command, args,
        [this, profile](IJsonValue const &value) {
            editing = false;
            refresh();
            if (profile != activeProfile() || page != 3)
                return;
            auto result = value.GetObject();
            auto succeeded = result.GetNamedArray(L"succeeded");
            auto failed = result.GetNamedArray(L"failed");
            auto total = result.GetNamedNumber(L"requested");
            if (total != static_cast<double>(succeeded.Size()) + failed.Size())
                throw hresult_invalid_argument(tr(L"Invalid service response"));
            wstring summary = wstring(tr(L"Successful")) + L"   " + to_wstring(succeeded.Size()) +
                              L" / " + text(result, L"requested");
            for (auto const &item : failed) {
                auto failure = item.GetObject();
                summary += L"\n" + wstring(failure.GetNamedString(L"name")) + L" · " +
                           wstring(failure.GetNamedString(L"error"));
            }
            info(tr(L"Providers"), summary);
        },
        [this] {
            editing = false;
            render();
        });
}

void Shell::credentialCleanup() {
    call(L"preview_credential_gc", Json{}, [this](auto const &value) {
        auto snapshot = value.GetObject();
        auto orphanCount = snapshot.GetNamedNumber(L"orphan_count");
        auto refs = snapshot.GetNamedArray(L"orphan_references");
        auto id = text(snapshot, L"preview_id");
        if (id.empty() || orphanCount != refs.Size())
            throw hresult_invalid_argument(tr(L"Invalid service response"));
        if (refs.Size() == 0) {
            info(tr(L"Unused credentials"), L"0");
            return;
        }
        auto args = with(L"preview_id", id);
        wstring items = wstring(tr(L"Unused credentials")) + L" · " + to_wstring(refs.Size());
        for (auto const &entry : refs) {
            auto reference = entry.GetObject().GetNamedString(L"id");
            if (reference.empty())
                throw hresult_invalid_argument(tr(L"Invalid service response"));
            items += L"\n" + wstring(reference);
        }
        auto block = label(items);
        block.TextWrapping(TextWrapping::Wrap);
        ScrollViewer box;
        box.MaxHeight(320);
        box.Content(block);
        present(
            tr(L"Remove unused credentials?"), box, tr(L"Delete"),
            [this, args, orphanCount] {
                call(L"commit_credential_gc", args, [this, orphanCount](auto const &receipt) {
                    auto result = receipt.GetObject();
                    if (result.GetNamedNumber(L"removed_count") != orphanCount)
                        throw hresult_invalid_argument(tr(L"Invalid service response"));
                    info(tr(L"Removed"), text(result, L"removed_count"));
                });
            },
            [this, args] { call(L"cancel_credential_gc", args); });
    });
}

void Shell::migrateSubscription() {
    input(tr(L"Legacy folder path"), L"", [this](wstring folder) {
        if (folder.empty())
            throw hresult_invalid_argument(tr(L"Legacy folder path"));
        call(L"preview_legacy_cfw_profile_migration", with(L"source_directory", folder),
             [this](auto const &data) {
                 auto item = data.GetObject();
                 auto previewStatus = text(item, L"status");
                 if (previewStatus == L"no_active_profile" || previewStatus == L"not_subscription") {
                     info(tr(L"Migrate subscription"),
                          text(item, L"reason", tr(L"No active subscription")));
                     return;
                 }
                 auto id = text(item, L"preview_id"), name = text(item, L"name"),
                      host = text(item, L"source_host");
                 if (previewStatus != L"ready" || !flag(item, L"active") || id.empty() || name.empty() ||
                     host.empty())
                     throw hresult_invalid_argument(tr(L"Invalid service response"));
                 auto args = with(L"preview_id", id);
                 args.Insert(L"confirmed", Value::CreateBooleanValue(true));
                 auto summary = label(name + L"\n" + host + L"  ·  " + text(item, L"legacy_bytes") + L" B");
                 summary.TextWrapping(TextWrapping::Wrap);
                 present(tr(L"Migrate selected legacy subscription"), summary, tr(L"Apply"),
                         [this, args] { mutate(L"commit_legacy_cfw_profile_migration", args); });
             });
    });
}

fire_and_forget Shell::dropFiles(Shell *requestor, DragEventArgs args) {
    using namespace winrt::Windows::ApplicationModel::DataTransfer;
    using namespace winrt::Windows::Storage;
    auto deferral = args.GetDeferral();
    try {
        auto items = co_await args.DataView().GetStorageItemsAsync();
        std::vector<wstring> paths;
        for (auto const &item : items) {
            if (!item.IsOfType(StorageItemTypes::File))
                continue;
            auto path = wstring(item.Path());
            auto pos = path.rfind(L'.');
            if (pos == wstring::npos)
                continue;
            auto ext = path.c_str() + pos;
            if (!_wcsicmp(ext, L".yaml") || !_wcsicmp(ext, L".yml") || !_wcsicmp(ext, L".json") ||
                !_wcsicmp(ext, L".conf") || !_wcsicmp(ext, L".txt"))
                paths.push_back(std::move(path));
        }
        if (owner == requestor) {
            if (!owner->ready || owner->editing || owner->root.Children().Size() != 1)
                owner->error(owner->tr(L"Service busy or unavailable"));
            else if (paths.empty())
                owner->error(owner->tr(L"Drag-drop requires a JSON, YAML, or node-link text profile"));
            else {
                args.AcceptedOperation(DataPackageOperation::Copy);
                owner->navigate(2);
                std::reverse(paths.begin(), paths.end());
                owner->editing = true;
                owner->importFiles(std::move(paths));
            }
        }
    } catch (hresult_error const &e) {
        if (owner == requestor)
            owner->error(e.message());
    } catch (std::exception const &e) {
        if (owner == requestor)
            owner->error(to_hstring(e.what()));
    }
    deferral.Complete();
}

void Shell::importFiles(std::vector<wstring> paths) {
    auto args = with(L"path", paths.back());
    paths.pop_back();
    args.Insert(L"activate", Value::CreateBooleanValue(true));
    call(
        L"import_profile_file", args,
        [this, pendingFiles = std::move(paths)](auto const &) mutable {
            if (!pendingFiles.empty())
                return importFiles(std::move(pendingFiles));
            editing = false;
            refresh();
        },
        [this] {
            editing = false;
            loadPage();
            render();
        });
}

void Shell::progress(Json const &data) {
    if (preparingVersion.empty() || text(data, L"version") != preparingVersion)
        return;
    auto phase = text(data, L"phase");
    if (phase == L"verifying")
        updateProgress = tr(L"Verifying update…");
    else if (phase == L"downloading") {
        auto bytes = data.GetNamedNumber(L"downloaded");
        auto total = data.GetNamedValue(L"total");
        if (bytes < 0)
            throw hresult_invalid_argument(tr(L"Invalid service response"));
        updateProgress = tr(L"Downloading update…");
        if (total.ValueType() == Kind::Null)
            updateProgress += std::format(L"  {:.1f} MiB", bytes / 1048576.);
        else if (total.GetNumber() > 0 && bytes <= total.GetNumber())
            updateProgress += std::format(L"  {}%", static_cast<unsigned>(bytes * 100 / total.GetNumber()));
        else
            throw hresult_invalid_argument(tr(L"Invalid service response"));
    } else
        throw hresult_invalid_argument(tr(L"Invalid service response"));
    if (progressLabel)
        progressLabel.Text(updateProgress);
}

void Shell::cancelUpdate() {
    if (cancellingUpdate || committingUpdate)
        return;
    cancellingUpdate = true;
    // Cancel immediately withdraws the old install action. Only a new host
    // observation can restore it after an ambiguous cleanup result.
    updateReviews.invalidate();
    preparations.invalidate();
    reviewingUpdate = false;
    stagedVersion.clear();
    preparingVersion.clear();
    updateProgress.clear();
    cancelError.clear();
    render();
    call(
        L"cancel_update_install", Json{},
        [this](auto const &data) {
            cancellingUpdate = false;
            auto cancelled = text(data.GetObject(), L"cancelled");
            if (cancelled != L"staged" && cancelled != L"preparation") {
                if (cancelled != L"nothing") {
                    cancelError = tr(L"Invalid service response");
                    error(cancelError);
                }
                reviewUpdates(false);
            }
            render();
        },
        [this] {
            cancellingUpdate = false;
            cancelError = wstring(warning.Text());
            reviewUpdates(false);
            render();
        });
}

void Shell::commitUpdate(Json const &args) {
    if (committingUpdate || cancellingUpdate || stagedVersion.empty() ||
        stagedVersion != text(args, L"expected_version"))
        return;
    committingUpdate = true;
    call(L"commit_update_install", args, {}, [this] {
        committingUpdate = false;
        reviewUpdates(false);
    });
}

void Shell::reviewUpdates(bool check) {
    auto request = updateReviews.begin();
    stagedVersion.clear();
    reviewingUpdate = true;
    auto failed = [this, request] {
        if (!updateReviews.accepts(request))
            return;
        reviewingUpdate = false;
        reviewFailed = true;
        if (page == 8)
            render();
    };
    call(L"resolve_update_install", Json{}, [this, check, request](auto const &data) {
        if (!updateReviews.accepts(request))
            return;
        reviewingUpdate = false;
        reviewFailed = true;
        auto result = data.GetObject();
        auto outcome = result.GetNamedObject(L"outcome");
        auto state = text(outcome, L"state");
        auto version = text(outcome, L"version");
        if (state == L"installed" && !version.empty())
            updateNotice = wstring(tr(L"Installed")) + L" · " + version;
        else if (state == L"failed" && !version.empty() && !text(outcome, L"code").empty()) {
            updateNotice =
                wstring(tr(L"Update failed")) + L" · " + version + L" · " + text(outcome, L"code");
            error(updateNotice);
        } else if (state != L"none")
            throw hresult_invalid_argument(tr(L"Invalid service response"));
        auto active = result.GetNamedValue(L"pending");
        if (active.ValueType() != Kind::Null) {
            auto job = active.GetObject();
            auto phase = text(job, L"phase");
            auto requested = text(job, L"version");
            if (requested.empty() ||
                (phase != L"staged" && phase != L"preparing" && phase != L"committing"))
                throw hresult_invalid_argument(tr(L"Invalid service response"));
            if (phase == L"staged")
                stagedVersion = requested;
            else
                updateNotice = requested + L" · " + phase;
        } else {
            stagedVersion.clear();
            if (check)
                call(L"check_for_updates", Json{}, [this](auto const &value) {
                    update = value.GetObject();
                    if (page == 8)
                        render();
                });
        }
        reviewFailed = false;
        if (page == 8)
            render();
    }, failed);
}

void Shell::updateControls(StackPanel const &row) {
    if (!cancelError.empty())
        add(row, label(cancelError));
    if (!updateNotice.empty())
        add(row, label(updateNotice));
    if (cancellingUpdate || reviewingUpdate) {
        add(row, label(tr(L"Checking…")));
        return;
    }
    if (reviewFailed) {
        add(row, button(tr(L"Retry"), [this] { reviewUpdates(false); }));
        return;
    }
    if (!preparingVersion.empty()) {
        progressLabel = label(updateProgress);
        add(row, progressLabel);
        add(row, button(tr(L"Cancel download"), [this] { cancelUpdate(); }));
        return;
    }
    if (!stagedVersion.empty()) {
        auto args = with(L"expected_version", stagedVersion);
        add(row, button(wstring(tr(L"Install and restart")) + L" · " + stagedVersion, [this, args] {
                confirm(tr(L"Install and restart?"), [this, args] { commitUpdate(args); });
            }));
        add(row, button(tr(L"Cancel download"), [this] { cancelUpdate(); }));
        return;
    }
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
    auto release = button(tr(L"Release page"), [this, args] {
        if (std::exchange(openingRelease, true))
            return;
        auto finished = [this] {
            openingRelease = false;
            if (page == 8)
                render();
        };
        try {
            call(L"open_available_update", args, [finished](auto const &) { finished(); }, finished);
        } catch (...) {
            openingRelease = false;
            throw;
        }
    });
    release.IsEnabled(!openingRelease);
    add(row, release);
    if (flag(object(update, L"install"), L"supported")) {
        add(row, button(tr(L"Download and verify"), [this, args, version] {
                if (!preparingVersion.empty() || !stagedVersion.empty() || cancellingUpdate ||
                    committingUpdate || reviewingUpdate || reviewFailed)
                    return;
                auto request = preparations.begin();
                cancelError.clear();
                preparingVersion = version;
                updateProgress = tr(L"Downloading update…");
                render();
                auto finished = [this, request] {
                    if (!preparations.accepts(request))
                        return;
                    preparingVersion.clear();
                    updateProgress.clear();
                    render();
                };
                call(
                    L"prepare_update_install", args,
                    [this, args, version, finished, request](auto const &data) {
                        if (!preparations.accepts(request))
                            return;
                        if (data.ValueType() != Kind::Object ||
                            text(data.GetObject(), L"version") != version) {
                            finished();
                            error(tr(L"Version changed"));
                            reviewUpdates(false);
                            return;
                        }
                        stagedVersion = version;
                        finished();
                        if (page == 8 && !cancellingUpdate && root.Children().Size() == 1)
                            present(
                                version + L" · " + tr(L"Install and restart?"), nullptr,
                                tr(L"Install and restart"), [this, args] { commitUpdate(args); },
                                [this] { cancelUpdate(); });
                    },
                    finished);
            }));
    } else
        add(row, label(text(object(update, L"install"), L"code", tr(L"In-app update unavailable")), 13,
                       false, true));
}

// Bound the number of XAML controls irrespective of traffic volume. Search
// still examines the entire locally available stream, before pagination.
void Shell::paginate(size_t total, StackPanel const &target) {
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
    add(target, controls);
}

void Shell::subscriptionInterval(StackPanel const &items) {
    auto control = button(tr(L"Auto update"), [this] {
        auto choices = stack(10);
        for (auto [code, caption] :
             {std::pair{L"off", tr(L"off")}, std::pair{L"six_hours", tr(L"six_hours")},
              std::pair{L"twelve_hours", tr(L"twelve_hours")}, std::pair{L"daily", tr(L"daily")},
              std::pair{L"weekly", tr(L"weekly")}}) {
            add(choices, choiceButton(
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
              else
                  next.Insert(settingsKey,
                              Value::CreateNumberValue(portNumber(value, tr(L"Invalid port or MTU"))));
              saveRuntime(sourceSnapshot, next);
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
                add(rows, button(tr(L"Restore defaults"), [this, file, detail = text(entry, L"reason")] {
                        dismissSheet();
                        confirmRepair(file, detail);
                    }));
            }
        }
        ScrollViewer view;
        view.Content(rows);
        view.MaxHeight(380);
        present(tr(L"Check settings files"), view);
    });
}

void Shell::confirmRepair(wstring const &file, wstring const &reason) {
    auto detail = label(reason);
    detail.TextWrapping(TextWrapping::Wrap);
    present(file + L" · " + tr(L"Keep a copy and reset this file?"), detail, tr(L"Confirm"), {}, {},
            [this, file](TextBlock const &validation) {
                savingSheet = true;
                validation.Visibility(Visibility::Collapsed);
                auto failed = [this, validation] {
                    savingSheet = false;
                    validation.Text(warning.Text());
                    validation.Visibility(Visibility::Visible);
                };
                try {
                    // The host rereads the file under its lock on each attempt.
                    call(L"replace_unreadable_settings", with(L"file", file),
                         [this, file, failed](IJsonValue const &data) {
                             if (data.ValueType() != Kind::Object ||
                                 text(data.GetObject(), L"file") != file ||
                                 text(data.GetObject(), L"kept_as").empty()) {
                                 error(tr(L"Invalid response ID"));
                                 failed();
                                 return;
                             }
                             savingSheet = false;
                             dismissSheet();
                             info(tr(L"Backup"), text(data.GetObject(), L"kept_as"));
                             refresh();
                         },
                         failed);
                } catch (...) {
                    savingSheet = false;
                    throw;
                }
            });
}
