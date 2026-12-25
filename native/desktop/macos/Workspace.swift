import SwiftUI
import UniformTypeIdentifiers

func formatted(_ value: Any) throws -> String {
  if let text = value as? String { return text }
  let bytes = try JSONSerialization.data(
    withJSONObject: value,
    options: [.prettyPrinted, .sortedKeys, .fragmentsAllowed, .withoutEscapingSlashes])
  return String(decoding: bytes, as: UTF8.self)
}
struct GeneralSettings: View {
  let model: DesktopModel
  @State private var form = false
  @State private var geo: String?
  @State private var geoHelp: String?
  var effective: Record { model.runtime.obj("effective") }
  var body: some View {
    ScrollView {
      VStack(spacing: 0) {
        row("Port", "network") {
          if let raw = effective.number("mixed_port"), let port = UInt16(exactly: raw), port > 0 {
            Button {
              let commands = [
                "export https_proxy=http://127.0.0.1:\(port)",
                "export http_proxy=http://127.0.0.1:\(port)",
                "export all_proxy=socks5://127.0.0.1:\(port)",
              ].joined(separator: "\n")
              let pasteboard = model.pasteboard
              pasteboard.clearContents()
              if !pasteboard.setString(commands, forType: .string) {
                model.issue = model.t("Unable to copy proxy commands")
              }
            } label: {
              Image(systemName: "terminal")
            }
            .help(model.t("Copy proxy export commands for Terminal"))
            .accessibilityLabel(model.t("Copy proxy export commands for Terminal"))
          }
          Button(effective.number("mixed_port").map { String(Int($0)) } ?? "—") { form = true }
        }
        row("Allow LAN", "desktopcomputer") {
          Toggle(
            "",
            isOn: Binding(
              get: { effective["lan_proxy"] is Record },
              set: { enabled in
                if enabled { form = true } else { model.run("set_allow_lan", ["enabled": false]) }
              })
          ).labelsHidden().toggleStyle(.switch).accessibilityLabel(model.t("Allow LAN")).help(
            model.t(
              "LAN sharing uses a separate listener restricted to explicitly trusted private source networks."
            ))
        }
        row("Log Level", "list.bullet") { Button(effective.label("log_level")) { form = true } }
        row("IPv6 DNS", "globe") { RuntimeToggle(model: model, key: "ipv6_dns_enabled") }
        row("Engine", "cpu") {
          Text(model.status)
          if model.engine["service_approval"] is String {
            Button(model.t("Approve")) { model.run("open_login_items_settings") }
          }
          if model.engine.flag("startup_recovery_available") {
            Button(model.t("Retry")) { model.run("reconcile_startup_services") }
          } else {
            let active = model.phase == .connected
            Button(model.t(active ? "Stop" : "Start")) {
              model.run("set_core_enabled", ["enabled": !active])
            }
            .disabled(
              !model.canRun || (!active && !model.engine.obj("capabilities").flag("local_proxy")))
          }
        }
        row("TUN MTU", "speedometer") {
          Button(effective.number("tunnel_mtu").map { String(Int($0)) } ?? "—") { form = true }
        }
        row("Home Directory", "folder") {
          Button(model.t("Open")) { model.run("reveal_home_directory") }
        }
        row("GeoIP Database", "globe.asia.australia") {
          if let geo { Text(geo).textSelection(.enabled) }
          Button(model.t("Check file")) {
            model.run("geoip_database_status") { value in
              guard let result = value as? Record, let present = result["present"] as? Bool else {
                model.issue = model.t("Invalid service response")
                return
              }
              geo =
                present
                ? result.label("file_name") + " · " + amount(result.number("size_bytes"))
                : model.t("Database not found")
            }
          }
        }
        row("TUN Mode", "lock.shield") {
          recovery(tun: true)
          EngineToggle(model: model, isTunnel: true).labelsHidden().help(
            model.t(
              "TUN Mode runs the packet tunnel as a signed NetworkExtension System Extension. macOS asks for approval once, under System Settings › General › Login Items & Extensions; until it is approved the switch stays unavailable."
            ))
          Button {
            geoHelp =
              model.t(
                "TUN Mode runs the packet tunnel as a signed NetworkExtension System Extension. macOS asks for approval once, under System Settings › General › Login Items & Extensions; until it is approved the switch stays unavailable."
              ) + "\n\n"
              + model.t(
                "This app never writes host DNS, because the legacy restore value carries no per-service ownership identity. Clear or set custom DNS per service in System Settings › Network › Details › DNS."
              )
          } label: {
            Image(systemName: "info.circle")
          }.accessibilityLabel(model.t("System DNS"))
        }
        row("Mixin", "square.stack") {
          Button(model.t("Unavailable")) {
            geoHelp = model.t(
              "Mixin is unavailable: the engine configuration is projected by the app, and an imported document may only describe routing and outbound policy."
            )
          }
        }
        row("System Proxy", "network.badge.shield.half.filled") {
          recovery(tun: false)
          EngineToggle(model: model, isTunnel: false).labelsHidden()
        }
        row("Start with macOS", "power") {
          Text(model.preferences.obj("launch_at_login").label("live_status")).foregroundStyle(
            .secondary)
          Toggle(
            "",
            isOn: Binding(
              get: { model.settings.flag("launch_at_login") },
              set: { model.run("set_launch_at_login_enabled", ["enabled": $0]) })
          ).labelsHidden().toggleStyle(.switch).accessibilityLabel(model.t("Launch at login"))
        }
      }.disabled(!model.ready || model.busy).padding(.horizontal, 18).padding(.vertical, 6).card()
    }.alert(
      model.t("General"),
      isPresented: Binding(get: { geoHelp != nil }, set: { if !$0 { geoHelp = nil } })
    ) {
      Button(model.t("Close")) { geoHelp = nil }
    } message: {
      Text(geoHelp ?? "")
    }
    .sheet(isPresented: $form) { NetworkForm(model: model, source: model.runtime) }
  }
  @ViewBuilder func recovery(tun: Bool) -> some View {
    let requested =
      model.target == "tunnel_system_proxy" || model.target == (tun ? "tunnel" : "system_proxy")
    let active = tun ? model.tunnel : model.proxy
    let command = tun ? "set_tun_enabled" : "set_system_proxy_enabled"
    if requested && !active && model.phase != .unknown {
      if (tun && model.state == "awaiting_approval")
        || (model.phase == .failed && !model.snapshot.obj("state").flag("recheck_pending"))
      {
        Button(model.t(model.state == "awaiting_approval" ? "Approve" : "Retry")) {
          model.run(command, ["enabled": true])
        }.disabled(!model.engine.obj("capabilities").flag(tun ? "tunnel" : "system_proxy"))
      }
      Button(model.t("Cancel request")) { model.run(command, ["enabled": false]) }
    }
  }
  func row<Content: View>(_ key: String, _ icon: String, @ViewBuilder content: () -> Content)
    -> some View
  {
    VStack(spacing: 0) {
      HStack(spacing: 12) {
        Image(systemName: icon).foregroundStyle(.tint).frame(width: 24)
        Text(model.t(key)).font(.body.weight(.medium))
        Spacer()
        content()
      }.frame(minHeight: 47)
      Divider()
    }
  }
}
struct RuntimeToggle: View {
  let model: DesktopModel
  let key: String
  var body: some View {
    let current = model.runtime.obj("effective")[key] as? Bool
    Toggle(
      "",
      isOn: Binding(
        get: { current == true },
        set: { model.run("set_runtime_switch", ["setting": key, "enabled": $0]) })
    )
    .toggleStyle(.switch).labelsHidden().disabled(
      current == nil || model.busy || model.runtime["change_refused"] is String)
  }
}
private struct NetworkForm: View {
  let model: DesktopModel
  let source: Record
  @Environment(\.dismiss) var dismiss
  @State var port = ""
  @State var mtu = ""
  @State var level = ""
  @State var ipv6 = false
  @State var lan = false
  @State var address = ""
  @State var lanPort = ""
  @State var ranges = ""
  @State var error: String?
  @State var saving = false
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text(model.t("Network settings")).font(.title2.bold())
      Form {
        TextField(model.t("Port"), text: $port)
        Picker(model.t("Log Level"), selection: $level) {
          ForEach(["trace", "debug", "info", "warn", "error", "fatal", "silent"], id: \.self) {
            Text($0).tag($0)
          }
        }
        TextField("TUN MTU", text: $mtu)
        Toggle("IPv6 DNS", isOn: $ipv6)
        Toggle(model.t("Allow LAN"), isOn: $lan)
        if lan {
          TextField(model.t("Bind address"), text: $address)
          TextField(model.t("LAN port"), text: $lanPort)
          TextField(model.t("Trusted source ranges"), text: $ranges, axis: .vertical)
        }
      }.disabled(saving)
      if let error { Text(error).foregroundStyle(.red) }
      HStack {
        Spacer()
        Button(model.t("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
        Button(model.t("Apply")) { save() }.keyboardShortcut(.defaultAction)
      }
      .disabled(saving)
    }.padding(24).frame(width: 510).interactiveDismissDisabled(saving).onAppear {
      let current = source.obj("settings")
      port = current.number("preferred_mixed_port").map { String(Int($0)) } ?? ""
      level = current.string("log_level")
      mtu = current.number("tunnel_mtu").map { String(Int($0)) } ?? ""
      ipv6 = source.flag("saved_ipv6_dns_enabled")
      lan = current.flag("allow_lan")
      let info = current.obj("lan_proxy")
      address = info.string("listen")
      lanPort = info.number("port").map { String(Int($0)) } ?? ""
      ranges = (info["allowed_source_cidrs"] as? [String] ?? []).joined(separator: ", ")
    }
  }
  func save() {
    guard let size = UInt16(mtu), port.isEmpty || UInt16(port) != nil else {
      error = model.t("Invalid port or MTU")
      return
    }
    var next = source.obj("settings")
    if let value = UInt16(port) {
      next["preferred_mixed_port"] = value
    } else {
      next["preferred_mixed_port"] = NSNull()
    }
    next["tunnel_mtu"] = size
    next["log_level"] = level
    if ipv6 != source.flag("saved_ipv6_dns_enabled") { next["ipv6_dns_enabled"] = ipv6 }
    next["allow_lan"] = lan
    if lan {
      guard let value = UInt16(lanPort) else {
        error = model.t("Invalid LAN port")
        return
      }
      next["lan_proxy"] =
        [
          "port": value, "listen": address,
          "allowed_source_cidrs": ranges.split { $0 == "," || $0.isWhitespace }.map(String.init),
        ] as Record
    } else {
      next["lan_proxy"] = NSNull()
    }
    let basis: Record = [
      "in_force": source.flag("in_force"),
      "saved_ipv6_dns_enabled": source.flag("saved_ipv6_dns_enabled"),
    ]
    saving = true
    Task {
      defer { saving = false }
      do {
        model.runtime = try await model.bridge.object(
          "write_runtime_settings_snapshot",
          ["settings": next, "basis": basis, "revision": source["revision"] ?? NSNull()])
        dismiss()
        await model.refresh()
      } catch { self.error = error.localizedDescription }
    }
  }
}
struct DocumentPanel: Identifiable {
  let id = UUID()
  let title: String
  var value: String = ""
  var name: String = ""
  var importKind: String?
  var section: String?
  var submit: ((String, String) async throws -> Void)?
}
struct Editor: View {
  @State var input: DocumentPanel
  @State private var selection: TextSelection?
  @FocusState private var editingBody: Bool
  @Environment(\.dismiss) var dismiss
  let model: DesktopModel
  @State private var error: String?
  @State private var busy = false
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text(input.title).font(.title2.bold())
      if input.importKind != nil { TextField(model.t("Name"), text: $input.name) }
      if input.importKind == "url" {
        SecureField("HTTPS", text: $input.value)
      } else {
        if input.submit == nil {
          ScrollView {
            Text(input.value).font(.body.monospaced()).textSelection(.enabled).frame(
              maxWidth: .infinity, alignment: .leading)
          }.frame(minHeight: 220, maxHeight: 450)
        } else {
          TextEditor(text: $input.value, selection: $selection).font(.body.monospaced()).frame(
            minHeight: 250
          )
          .focused($editingBody)
          .task {
            guard let key = input.section else { return }
            editingBody = true
            if let match = input.value.range(
              of: "\"" + key + "\"\\s*:", options: .regularExpression)
            {
              selection = TextSelection(range: match)
            }
          }
        }
      }
      if let error { Text(error).foregroundStyle(.red) }
      HStack {
        Spacer()
        Button(model.t(input.submit == nil ? "Close" : "Cancel")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        if let submit = input.submit {
          Button(model.t("Apply")) {
            busy = true
            Task {
              defer { busy = false }
              do {
                try await submit(input.name, input.value)
                dismiss()
                await model.refresh()
              } catch { self.error = error.localizedDescription }
            }
          }.keyboardShortcut(.defaultAction)
        }
      }.disabled(busy)
    }.padding(22).frame(minWidth: 520, idealWidth: 630).interactiveDismissDisabled(busy)
  }
}
struct Workspace: View {
  @Bindable var model: DesktopModel
  @State private var query = ""
  @State private var listSearch = ListSearch()
  @State var editor: DocumentPanel?
  @State private var vault: VaultForm?
  @State private var automation: AutomationDraft?
  @State private var qr: SubscriptionQR?
  @State private var removal: Record?
  @State private var forceQuit = false
  @State private var logLevel = "all"
  @State private var showNodes = true
  @State private var pendingBreak: Record?
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      if model.page != .settings && model.page != .feedback {
        HStack {
          if model.page == .rules || model.page == .logs {
            TextField(
              model.t("Search"),
              text: Binding(get: { listSearch.text }, set: { listSearch = ListSearch($0) })
            )
            .textFieldStyle(.roundedBorder)
            if listSearch.literal { Text(model.t("Plain text search")).font(.caption) }
          } else {
            TextField(model.t("Search"), text: $query).textFieldStyle(.roundedBorder)
          }
          if model.page == .profiles {
            Button(model.t("Update all")) { updateAllProfiles() }
              .disabled(!model.ready || model.busy)
            ProfileOptions(model: model)
            importMenu
          }
          if model.page == .logs {
            Picker("", selection: $logLevel) {
              ForEach(["all", "debug", "info", "warning", "error"], id: \.self) { Text($0).tag($0) }
            }.frame(width: 100)
            Button(model.t(model.pauseLogs ? "Resume" : "Pause")) { model.toggleStream(log: true) }
            Button(model.t("Copy")) {
              let content = model.lines.map { record in
                let time = record.string("time")
                let level = record.string("level")
                return "[" + time + "] " + level + " " + record.string("message")
              }.joined(separator: "\n")
              model.pasteboard.clearContents()
              if !model.pasteboard.setString(content, forType: .string) {
                model.issue = model.t("Copy logs refused: {error}").replacingOccurrences(
                  of: "{error}", with: "NSPasteboard")
              }
            }.disabled(model.lines.isEmpty)
            Button(model.t("Clear")) { model.lines = [] }
          }
          if model.page == .providers, let selection = model.providerSelection {
            Menu(model.t("Update all")) {
              ForEach(
                [
                  "update_all_providers", "update_all_proxy_providers", "update_all_rule_providers",
                  "health_check_all_proxy_providers",
                ], id: \.self
              ) { action in
                Button(model.t(action)) {
                  providerBatch(action, selection: selection)
                }
              }
            }
          }
        }
      }
      ScrollViewReader { reader in
        ScrollView {
          LazyVStack(alignment: .leading, spacing: 10) {
            switch model.page {
            case .profiles: profiles
            case .proxies: proxyGrid(reader)
            case .providers: providers
            case .rules: rows(model.rules)
            case .logs:
              rows(
                model.lines.reversed().filter {
                  logLevel == "all" || $0.string("level") == logLevel
                })
            case .settings: settings
            case .feedback: about
            default: EmptyView()
            }
          }.frame(maxWidth: .infinity, alignment: .leading)
        }
      }
    }.onChange(of: model.page) {
      query = ""
      listSearch = ListSearch()
    }.sheet(item: $editor) { Editor(input: $0, model: model) }
      .sheet(item: $automation) { AutomationForm(model: model, draft: $0) }
      .sheet(item: $vault) { VaultEditor(model: model, form: $0) }
      .sheet(item: $qr) { result in
        VStack {
          Image(decorative: result.image, scale: 1).interpolation(.none).resizable().frame(
            width: 300, height: 300
          ).padding(24).background(.white)
          Text(model.t("Keep this subscription code private.")).font(.callout)
          Button(model.t("Close")) { qr = nil }.keyboardShortcut(.cancelAction)
        }.padding(20)
      }
      .confirmationDialog(
        model.t("Delete profile?"),
        isPresented: Binding(get: { removal != nil }, set: { if !$0 { removal = nil } }),
        presenting: removal
      ) { item in
        Button(model.t("Delete"), role: .destructive) {
          model.run("delete_profile", ["id": item.string("id")])
        }
      }
  }
  func match(_ str: String) -> Bool { query.isEmpty || str.localizedCaseInsensitiveContains(query) }
  func show(_ label: String, _ result: Any) {
    do { editor = DocumentPanel(title: model.t(label), value: try formatted(result)) } catch {
      model.issue = error.localizedDescription
    }
  }
  func providerBatch(_ command: String, selection: Record) {
    model.run(command, ["expected": selection]) { value in
      guard model.page == .providers, selection.string("profile_id") == model.active?.string("id")
      else { return }
      guard let result = value as? Record, let total = result["requested"] as? Int,
        let succeeded = result["succeeded"] as? [String],
        let failed = result["failed"] as? [Record],
        total == succeeded.count + failed.count
      else {
        model.issue = model.t("Invalid service response")
        return
      }
      var lines = ["\(model.t("Successful"))   \(succeeded.count) / \(total)"]
      for failure in failed {
        guard let name = failure["name"] as? String, let error = failure["error"] as? String else {
          model.issue = model.t("Invalid service response")
          return
        }
        lines.append(name + " · " + error)
      }
      editor = DocumentPanel(title: model.t("Providers"), value: lines.joined(separator: "\n"))
    }
  }

  func updateAllProfiles() {
    model.run("update_all_profiles") { value in
      guard let result = value as? Record, let updated = result["updated"] as? Int,
        let local = result["local"] as? Int, let cleanup = result["cleanup_pending"] as? Int,
        let failed = result["failures"] as? [Record]
      else {
        model.issue = model.t("Invalid service response")
        return
      }
      var lines = [
        model.t("Updated subscriptions") + "  " + String(updated),
        model.t("Local profiles skipped") + "  " + String(local),
        model.t("Credential cleanup pending") + "  " + String(cleanup),
      ]
      lines += failed.map { $0.label("name") + " · " + $0.label("reason") }
      editor = DocumentPanel(title: model.t("Update all"), value: lines.joined(separator: "\n"))
    }
  }
  var importMenu: some View {
    Menu(model.t("Import")) {
      ForEach(["url", "text"], id: \.self) { kind in
        Button(model.t(kind == "url" ? "Import from URL" : "Import from text")) {
          editor = DocumentPanel(title: model.t("Import"), importKind: kind) { name, value in
            var args: Record = [kind == "url" ? "url" : "body": value]
            if !name.isEmpty { args["name"] = name }
            if kind == "url" { args["activate"] = true }
            _ = try await model.bridge.invoke("import_profile_" + kind, args)
          }
        }
      }
      Button(model.t("Import from file")) {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
          model.run("import_profile_file", ["path": url.path, "activate": true])
        }
      }
    }.fixedSize().disabled(!model.ready || model.busy)
  }
  @ViewBuilder var profiles: some View {
    let items = (model.records + model.invalid).filter { match($0.string("name")) }
    if items.isEmpty { empty("No profiles") }
    ForEach(items.indices, id: \.self) { i in
      let row = items[i]
      let id = row.string("id")
      HStack {
        Image(systemName: row.flag("active") ? "checkmark.circle.fill" : "doc.fill").font(.title2)
          .foregroundStyle(.tint)
        VStack(alignment: .leading, spacing: 6) {
          Text(row.label("name")).font(.headline)
          Text(
            row["error"] as? String ?? row.string("source_kind") + " · "
              + amount(row.number("bytes"))
          ).foregroundStyle(.secondary)
        }
        Spacer()
        Button(model.t("Select")) { model.run("select_profile", ["id": id]) }.disabled(
          row.flag("active") || row["error"] != nil)
        Menu {
          profileActions(row)
        } label: {
          Image(systemName: "ellipsis").accessibilityLabel(
            model.t("Profiles") + " · " + row.label("name"))
        }.fixedSize()
      }.padding(16).card().contextMenu { profileActions(row) }
    }
  }
  @ViewBuilder func profileActions(_ row: Record) -> some View {
    let id = row.string("id")
    Button(model.t("Select")) { model.run("select_profile", ["id": id]) }.disabled(
      row.flag("active") || row["error"] != nil)
    Button(model.t("Edit")) { edit(id) }
    Button(model.t("Edit outbounds section")) { edit(id, section: "outbounds") }
    Button(model.t("Edit route section")) { edit(id, section: "route") }
    if row.flag("active") { Button(model.t("Apply")) { model.run("apply_active_profile") } }
    Button(model.t("Edit externally")) { model.run("open_profile_externally", ["id": id]) }
    if row.string("source_kind").lowercased() == "subscription" {
      Button(model.t("Show subscription URL")) {
        model.run("read_profile_source_url", ["id": id]) { data in
          guard let source = data as? String else {
            model.issue = model.t("Invalid service response")
            return
          }
          editor = DocumentPanel(title: model.t("Show subscription URL"), value: source)
        }
      }
      Button(model.t("Update")) { model.run("update_profile", ["id": id]) }.disabled(
        row["error"] != nil)
      Button(model.t("QRCode")) {
        model.run("profile_qrcode_svg", ["id": id]) { result in
          guard let url = (result as? Record)?["source_url"] as? String else {
            model.issue = "No subscription URL"
            return
          }
          do { qr = try SubscriptionQR(Data(url.utf8)) } catch {
            model.issue = error.localizedDescription
          }
        }
      }
    }
    Button(model.t("Show in folder")) { model.run("reveal_profile", ["id": id]) }
    Button(model.t("Copy")) {
      model.run(
        "copy_profile",
        [
          "id": id, "name": row.string("name") + " " + model.t("Copy"),
          "copy_id": UUID().uuidString,
        ])
    }
    Button(model.t("Credentials")) {
      model.run("profile_credential_presence", ["id": id]) { data in
        guard let response = data as? Record, let entries = response["entries"] as? [Record],
          let digest = response["profile_digest"] as? String, !digest.isEmpty
        else {
          model.issue = "Invalid credential response"
          return
        }
        vault = VaultForm(id: id, digest: digest, entries: entries)
      }
    }
    Button(model.t("Settings")) {
      model.run("read_profile_text", ["id": id]) { result in
        guard let doc = result as? Record, doc.string("id") == id,
          let original = doc["name"] as? String, let revision = doc["source_revision"] as? Record,
          doc["source_url"] is String || doc["source_url"] is NSNull
        else {
          model.issue = model.t("Invalid service response")
          return
        }
        let source = doc.string("source_url")
        editor = DocumentPanel(
          title: model.t("Settings"), value: source, name: original, importKind: "url"
        ) { name, url in
          var args: Record = ["id": id]
          if name != original { args["name"] = name }
          if url != source {
            args["url"] = url
            args["source_revision"] = revision
          }
          guard args.count > 1 else { return }
          _ = try await model.bridge.invoke("update_profile_info", args)
        }
      }
    }
    Button(model.t("Delete"), role: .destructive) { removal = row }.disabled(
      row.flag("active") || row.flag("selected"))
  }
  @ViewBuilder func proxyGrid(_ reader: ScrollViewProxy) -> some View {
    if let group = model.group {
      let name = group.string("name")
      let nodes = group["options"] as? [String] ?? []
      let noTimeout = model.hidesTimeouts(in: name)
      HStack {
        Picker("", selection: Binding(get: { name }, set: { model.groupName = $0 })) {
          // The old picker can still update after a stream replaces the
          // groups. Capture its names instead of indexing a later snapshot.
          ForEach(model.groups.map { $0.string("name") }, id: \.self) { item in
            Text(item).tag(item)
          }
        }.labelsHidden()
        Toggle(
          model.t("Hide timeout"),
          isOn: Binding(
            get: { model.hidesTimeouts(in: name) }, set: { model.groupTimeouts[name] = $0 }))
        Toggle(model.t("Show node list"), isOn: $showNodes)
        Button(model.t(model.latencyTask == nil ? "Test latency" : "Cancel latency test")) {
          if let task = model.latencyTask {
            task.cancel()
          } else {
            showNodes = true
            model.measure(nodes)
          }
        }.disabled(model.busy && model.latencyTask == nil)
      }
      HStack {
        Button(model.t("Scroll to selected proxy")) {
          guard let selected = group["now"] as? String, nodes.contains(selected) else {
            model.issue = model.t("No selected proxy to scroll to")
            return
          }
          showNodes = true
          model.groupTimeouts[name] = false
          query = ""
          DispatchQueue.main.async { reader.scrollTo(selected, anchor: .center) }
        }
        if !model.stream.isEmpty {
          Button(model.t("Break connections")) { pendingBreak = model.stream }
            .confirmationDialog(
              model.t("Close all connections?"),
              isPresented: Binding(
                get: { pendingBreak != nil }, set: { if !$0 { pendingBreak = nil } }),
              presenting: pendingBreak
            ) { expected in
              Button(model.t("Close all"), role: .destructive) {
                model.run("close_all_connections", ["expected": expected])
              }
            }
        }
      }
      if showNodes {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 193), spacing: 12)], spacing: 12) {
          ForEach(
            nodes.filter { match($0) && (!noTimeout || model.delays[$0] != "timeout") }, id: \.self
          ) { node in
            Button {
              model.run(
                "select_proxy",
                ["profile_id": model.active?["id"] ?? NSNull(), "group": name, "proxy": node])
            } label: {
              VStack(alignment: .leading, spacing: 12) {
                HStack {
                  Text(node).font(.headline).lineLimit(1)
                  Spacer()
                  if group.string("now") == node {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.tint)
                  }
                }
                Text(model.delays[node] ?? model.t("Untested")).foregroundStyle(.secondary)
              }.padding(16).card()
            }.buttonStyle(.plain).disabled(
              group.string("kind").lowercased() != "selector" || model.busy
            ).id(node)
          }
        }
      }
    } else {
      empty("No proxy groups")
    }
  }
  @ViewBuilder var providers: some View {
    let selection = model.providerSelection
    if model.providers.rows("proxy_providers").isEmpty
      && model.providers.rows("rule_providers").isEmpty
    {
      empty("No providers")
    }
    ForEach(["proxy", "rule"], id: \.self) { kind in
      let entries = model.providers.rows(kind + "_providers").filter { match($0.string("name")) }
      ForEach(entries.indices, id: \.self) { i in
        let name = entries[i].string("name")
        HStack {
          Label(name, systemImage: "square.stack.3d.up").bold()
          if let health = entries[i].obj("extra")["health"] as? String {
            Text(health).foregroundStyle(.secondary)
          }
          Spacer()
          if let selection {
            let args: Record = ["expected": selection, "name": name]
            if kind == "proxy" {
              Button(model.t("Health check")) { model.run("health_check_proxy_provider", args) }
            }
            Button(model.t("Update")) { model.run("update_" + kind + "_provider", args) }
          }
        }.padding(16).card()
      }
    }
  }
  func fields(_ row: Record) -> [String] {
    row.rows("fields").map { $0.string("key") + "=" + $0.string("value") }
  }
  @ViewBuilder func rows(_ data: [Record]) -> some View {
    let items = data.filter { row in
      guard !listSearch.text.isEmpty else { return true }
      let keys =
        model.page == .rules
        ? ["index", "type", "payload", "value", "proxy", "outbound", "hits"]
        : ["time", "level", "source", "message"]
      let values = keys.compactMap { row[$0].map { String(describing: $0) } }
      return listSearch.matches((values + fields(row)).joined(separator: " "))
    }
    if items.isEmpty { empty(model.page == .rules ? "No rules" : "No logs") }
    ForEach(items.indices, id: \.self) { i in
      let row = items[i]
      HStack(alignment: .top) {
        Text(row.string("time").isEmpty ? String(i + 1) : row.string("time")).font(
          .caption.monospacedDigit()
        ).foregroundStyle(.secondary)
        Text(row.string("level") + row.string("type")).foregroundStyle(.tint)
        VStack(alignment: .leading) {
          Text(
            row["message"] as? String ?? row["payload"] as? String ?? row["value"] as? String
              ?? row.description)
          if !row.rows("fields").isEmpty {
            Text(fields(row).joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
          }
        }.textSelection(.enabled)
        Spacer()
        Text(row["proxy"] as? String ?? row.string("outbound")).bold()
      }.padding(12).card(12)
    }
  }
  func empty(_ key: String) -> some View {
    ContentUnavailableView(model.t(model.ready ? key : "Unavailable"), systemImage: model.page.icon)
      .frame(maxWidth: .infinity, minHeight: 240).card()
  }
  var settings: some View {
    VStack(spacing: 15) {
      uiPicker("Appearance", "theme", ["system", "light", "dark"])
      uiPicker("Language", "language", ["system", "en", "zh-Hans", "zh-Hant", "ja"])
      uiPicker("Font", "font_family", ["", "Avenir Next", "SF Mono"])
      Divider()
      ForEach(["retain_window_bounds", "silent_start", "check_for_updates"], id: \.self) { key in
        LabeledContent(model.t(key)) {
          Toggle(
            "", isOn: Binding(get: { model.settings.flag(key) }, set: { model.applyUI(key, $0) })
          ).labelsHidden().accessibilityLabel(model.t(key))
        }
      }
      Divider()
      ForEach(
        [
          "mainland_china_direct", "dns_leak_protection", "webrtc_leak_protection",
          "tcp_concurrency",
        ], id: \.self
      ) { key in
        LabeledContent(model.t(key)) { RuntimeToggle(model: model, key: key) }
      }
      HStack {
        Button(model.t("Automation")) {
          model.run("read_automation_settings") { value in
            guard let response = value as? Record else {
              model.issue = "Invalid automation response"
              return
            }
            do {
              automation = try AutomationDraft(response)
            } catch { model.issue = error.localizedDescription }
          }
        }
        Button(model.t("Network diagnostics")) {
          model.run("network_diagnostics") { show("Network diagnostics", $0) }
        }
        Button(model.t("Clear Fake IP cache")) {
          model.run("flush_fake_ip_cache") { _ in
            show("Clear Fake IP cache", model.t("Fake IP cache cleared"))
          }
        }.disabled(model.phase != .connected)
        Button(model.t("Open diagnostic logs…")) { model.run("reveal_logs_directory") }
      }
      Divider()
      HStack {
        Button(model.t("Runtime configuration")) {
          model.run("read_runtime_config_text") { show("Runtime configuration", $0) }
        }.disabled(model.active == nil)
        Button(model.t("Controller")) {
          model.run("controller_version") { show("Controller", $0) }
        }.disabled(model.phase != .connected)
        Button(model.t("Allow Wi-Fi name access…")) { model.run("request_wifi_name_access") }
      }
      MaintenanceActions(model: model)
      Divider()
      VStack(alignment: .leading, spacing: 10) {
        Text(model.t("This session only")).font(.headline)
        Toggle(model.t("Hide timed-out nodes by default"), isOn: $model.hideTimeouts)
        Toggle(
          model.t("Close connections after a node or mode change"), isOn: $model.breakOnProxyChange)
        Toggle(model.t("Show process"), isOn: $model.showProcess)
      }.frame(maxWidth: .infinity, alignment: .leading)
      Divider()
      MaintenanceEntry(model: model)
    }.toggleStyle(.switch).labeledContentStyle(.automatic).formStyle(.grouped).disabled(
      model.busy || !model.ready
    ).padding(20).card()
  }
  func uiPicker(_ title: String, _ key: String, _ options: [String]) -> some View {
    LabeledContent(model.t(title)) {
      Picker(
        "", selection: Binding(get: { model.settings.string(key) }, set: { model.applyUI(key, $0) })
      ) {
        ForEach(options, id: \.self) { value in
          Text(model.t(value.isEmpty ? "System" : value)).tag(value)
        }
      }.labelsHidden().accessibilityLabel(model.t(title)).frame(width: 220)
    }
  }
  var about: some View {
    VStack(spacing: 16) {
      Kitty(dark: false, globe: false).frame(width: 82)
      Text("Clash for Mac").font(.largeTitle.bold())
      Text("0.6.0 · Apple Silicon").foregroundStyle(.secondary)
      UpdateActions(model: model)
      Button(model.t("Force Quit"), role: .destructive) { forceQuit = true }
        .disabled(model.busy)
        .confirmationDialog(model.t("Force Quit"), isPresented: $forceQuit) {
          Button(model.t("Force Quit"), role: .destructive) {
            model.run("force_quit_app")
          }
        }
      if let url = URL(string: "https://github.com/billlza/cfw-rs/issues") {
        Link(model.t("Feedback"), destination: url)
      }
      Text("SwiftUI · Rust · sing-box").font(.callout)
    }.padding(45).frame(maxWidth: .infinity).card()
  }
}
