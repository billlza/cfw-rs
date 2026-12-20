import SwiftUI

struct AutomationDraft: Identifiable {
  struct Rule: Identifiable {
    let id = UUID()
    var kind = "ssid"
    var ssid = ""
    var mode = "local_proxy"
  }
  static let actions = [
    ("show_dashboard", "Show dashboard"), ("toggle_core", "Start / stop core"),
    ("toggle_system_proxy", "Toggle System Proxy"), ("toggle_tunnel", "Toggle TUN"),
  ]
  static let networks = [("wifi", "Any Wi-Fi"), ("wired", "Wired"), ("ssid", "Named Wi-Fi")]
  static let modes = [
    ("off", "Stop core"), ("local_proxy", "Local proxy"), ("system_proxy", "System Proxy"),
    ("tunnel", "TUN Mode"), ("tunnel_system_proxy", "TUN + System Proxy"),
  ]
  let id = UUID()
  let revision: Any
  let warnings: [String]
  var enabled: Bool
  var keys: [String: String] = [:]
  var rules: [Rule] = []

  init(_ snapshot: Record) throws {
    let invalid = DesktopError("Invalid automation settings")
    guard let revision = snapshot["revision"], revision is String || revision is NSNull,
      let saved = snapshot["settings"] as? Record,
      let shortcuts = saved["shortcuts"] as? [Record], shortcuts.count <= Self.actions.count,
      let enabled = saved["network_enabled"] as? Bool,
      let rules = saved["network_rules"] as? [Record], rules.count <= 16
    else { throw invalid }
    self.revision = revision
    self.enabled = enabled
    warnings = ["error", "network_error"].compactMap { snapshot[$0] as? String }
    for entry in shortcuts {
      let code = entry.string("action")
      guard Self.actions.contains(where: { $0.0 == code }), keys[code] == nil,
        let shortcut = entry["shortcut"] as? String, !shortcut.isEmpty
      else { throw invalid }
      keys[code] = shortcut
    }
    for entry in rules {
      let match = entry.obj("network")
      let kind = match.string("type")
      let mode = entry.string("mode")
      guard Self.networks.contains(where: { $0.0 == kind }),
        Self.modes.contains(where: { $0.0 == mode }),
        kind != "ssid" || !match.string("name").isEmpty
      else { throw invalid }
      self.rules.append(Rule(kind: kind, ssid: match.string("name"), mode: mode))
    }
  }

  var arguments: Record {
    let bindings: [Record] = Self.actions.compactMap { key, _ in
      guard let shortcut = keys[key]?.trimmingCharacters(in: .whitespacesAndNewlines),
        !shortcut.isEmpty
      else { return nil }
      return ["action": key, "shortcut": shortcut]
    }
    let networks: [Record] = rules.map {
      var match = ["type": $0.kind]
      if $0.kind == "ssid" { match["name"] = $0.ssid }
      return ["network": match, "mode": $0.mode]
    }
    let payload: Record = [
      "shortcuts": bindings, "network_rules": networks, "network_enabled": enabled,
    ]
    return ["revision": revision, "settings": payload]
  }
}

struct AutomationForm: View {
  let model: DesktopModel
  @State var draft: AutomationDraft
  @State private var saving = false
  @State private var failure: String?
  @Environment(\.dismiss) private var dismiss
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Label(model.t("Shortcuts & network rules"), systemImage: "command").font(.title2.bold())
      ScrollView {
        VStack(alignment: .leading, spacing: 12) {
          ForEach(draft.warnings.indices, id: \.self) {
            Text(draft.warnings[$0]).foregroundStyle(.orange)
          }
          ForEach(AutomationDraft.actions, id: \.0) { action, name in
            LabeledContent(model.t(name)) {
              TextField(
                "Control+Shift+P",
                text: Binding(get: { draft.keys[action] ?? "" }, set: { draft.keys[action] = $0 })
              )
              .frame(width: 230).accessibilityLabel(model.t(name))
            }
          }
          Divider()
          Toggle(model.t("Automatic network switching"), isOn: $draft.enabled).toggleStyle(.switch)
          Text(
            model.t(
              "The first matching rule applies after a network change or when enabled. Manual Stop stays stopped on the same network. Rules run while CFM is open."
            )
          )
          .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
          ForEach($draft.rules) { $rule in
            VStack(alignment: .leading, spacing: 8) {
              HStack(spacing: 8) {
                Picker(model.t("Network"), selection: $rule.kind) {
                  ForEach(AutomationDraft.networks, id: \.0) { kind, name in
                    Text(model.t(name)).tag(kind)
                  }
                }.labelsHidden()
                Picker(model.t("Engine"), selection: $rule.mode) {
                  ForEach(AutomationDraft.modes, id: \.0) { mode, name in
                    Text(model.t(name)).tag(mode)
                  }
                }.labelsHidden()
                Button {
                  move(rule.id, offset: -1)
                } label: {
                  Image(systemName: "arrow.up")
                }.disabled(rule.id == draft.rules.first?.id).help(model.t("Move up"))
                Button {
                  move(rule.id, offset: 1)
                } label: {
                  Image(systemName: "arrow.down")
                }.disabled(rule.id == draft.rules.last?.id).help(model.t("Move down"))
                Button(role: .destructive) {
                  draft.rules.removeAll { $0.id == rule.id }
                } label: {
                  Image(systemName: "trash")
                }.help(model.t("Delete"))
              }
              if rule.kind == "ssid" { TextField(model.t("Exact Wi-Fi name"), text: $rule.ssid) }
            }.padding(10).card(12)
          }
          Button(model.t("Add network rule")) { draft.rules.append(.init()) }.disabled(
            draft.rules.count >= 16)
        }.padding(3).textFieldStyle(.roundedBorder)
      }
      if let failure { Text(failure).foregroundStyle(.red).textSelection(.enabled) }
      HStack {
        Spacer()
        Button(model.t("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
        Button(model.t("Apply")) {
          saving = true
          Task {
            defer { saving = false }
            do {
              let reply = try await model.bridge.object(
                "write_automation_settings", draft.arguments)
              if let error = reply["error"] as? String { throw DesktopError(error) }
              dismiss()
            } catch { failure = error.localizedDescription }
          }
        }.keyboardShortcut(.defaultAction)
      }
    }.padding(22).frame(width: 590, height: 510).disabled(saving).interactiveDismissDisabled(saving)
  }
  private func move(_ id: UUID, offset: Int) {
    guard let i = draft.rules.firstIndex(where: { $0.id == id }),
      draft.rules.indices.contains(i + offset)
    else { return }
    draft.rules.swapAt(i, i + offset)
  }
}
