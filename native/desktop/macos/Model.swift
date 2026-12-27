import Foundation
import SwiftUI

enum Page: String, CaseIterable, Identifiable {
  case general, proxies, profiles, providers, logs, connections, rules, settings, feedback
  var id: String { rawValue }
  var label: String {
    switch self {
    case .general: "General"
    case .proxies: "Proxies"
    case .profiles: "Profiles"
    case .providers: "Providers"
    case .logs: "Logs"
    case .connections: "Connections"
    case .rules: "Rules"
    case .settings: "Settings"
    case .feedback: "About & Feedback"
    }
  }
  var icon: String {
    switch self {
    case .general: "house.fill"
    case .proxies: "globe"
    case .profiles: "doc.text.fill"
    case .providers: "person.2.fill"
    case .logs: "list.bullet.rectangle.fill"
    case .connections: "link"
    case .rules: "checkmark.shield.fill"
    case .settings: "gearshape.fill"
    case .feedback: "info.circle.fill"
    }
  }
}

enum Phase: Equatable { case unknown, off, pending, approval, connected, failed }
@MainActor @Observable
final class DesktopModel {
  let bridge = Bridge.shared
  let launched = Date()
  let defaults: UserDefaults
  var page: Page { didSet { defaults.set(page.id, forKey: "page") } }
  var overview: Bool { didSet { defaults.set(overview, forKey: "overview") } }
  var diagnostics: Bool { didSet { defaults.set(diagnostics, forKey: "diagnostics") } }
  var issue: String?
  var busy = false
  var ready = false
  var handoff = false
  var pendingChallenge: HandoffChallenge?
  var acknowledging = false
  var retirement: Retirement?
  var retirementMessage: String?
  var restartRequired = false
  var updateNotice: String?
  var foreground = false
  let icons = ProcessIcons()
  var locale = "en"
  var messages: [String: String] = [:]
  var preferences: Record = [:]
  var runtime: Record = [:]
  var engine: Record = [:]
  var records: [Record] = []
  var invalid: [Record] = []
  var providers: Record = [:]
  var providerSelection: Record? {
    let selection = providers.obj("selection")
    guard let active, selection.string("profile_id") == active.string("id"),
      !selection.string("revision").isEmpty else { return nil }
    return selection
  }
  var rules: [Record] = []
  var groups: [Record] = []
  var groupName = ""
  var showProcess = true
  var breakOnProxyChange = true
  var hideTimeouts = false {
    didSet { if oldValue != hideTimeouts { groupTimeouts.removeAll() } }
  }
  var groupTimeouts: [String: Bool] = [:]
  func hidesTimeouts(in group: String) -> Bool { groupTimeouts[group] ?? hideTimeouts }
  var delays: [String: String] = [:]
  var latencyTask: Task<Void, Never>?
  var savedDigest: String?
  var mode: String?
  var report: Record?
  var update: Record?
  var stagedVersion: String?
  var preparingVersion: String?
  var updateProgress: String?
  var cancellingUpdate = false
  var udpProbe: Record?
  var udpRevision: UInt32?
  var extraProbe: Record?
  var extraRevision: UInt32?
  var issueMessage: String? {
    guard let issue else { return nil }
    if issue.contains("Native bridge unavailable:") {
      return t("Native network service unavailable")
    }
    return issue.replacingOccurrences(of: NSHomeDirectory(), with: "~")
  }
  func invalidateChecks() {
    if report != nil { stale = true }
    reveal = false
    extraProbe = nil
    extraRevision = nil
    udpProbe = nil
    udpRevision = nil
    latencyTask?.cancel()
    lifecycleRevision += 1
  }
  var stale = false
  var requestID: String?
  var reveal = false
  var reportRevision: UInt32?
  var detail: String? {
    didSet {
      guard detail != oldValue, !stream.isEmpty else { return }
      let expected = stream
      let selected = detail
      Task {
        do {
          var args: Record = ["expected": expected]
          if let selected { args["id"] = selected }
          _ = try await bridge.invoke("inspect_connection", args)
        } catch {
          if NSDictionary(dictionary: expected).isEqual(to: stream) {
            issue = error.localizedDescription
          }
        }
      }
    }
  }
  var stream: Record = [:]
  var logStream: Record = [:]
  var traffic: Record = [:]
  var lines: [Record] = []
  var pauseLogs = false
  var paused = false
  var loading = false
  var dateOfSample: Date?
  var theme: ColorScheme? {
    switch settings.string("theme") {
    case "dark": .dark
    case "light": .light
    default: nil
    }
  }
  var settings: Record { preferences.obj("settings") }
  var active: Record? { records.first { $0.flag("active") } }
  var group: Record? {
    groups.first { $0.string("name") == groupName }
      ?? groups.first { $0.string("kind").lowercased() == "selector" }
      ?? groups.first
  }
  var node: String? { group?["now"] as? String }
  var snapshot: Record { engine.obj("snapshot") }
  var state: String { snapshot.obj("state").string("state") }
  var phase: Phase {
    if engine["service_approval"] is String { return .approval }
    switch state {
    case "off": return .off
    case "failed": return .failed
    case "awaiting_approval": return .approval
    case "local_proxy_active", "proxy_active", "tunnel_active", "tunnel_system_proxy_active":
      return snapshot.obj("state").obj("runtime").flag("ready") ? .connected : .unknown
    case "local_proxy_starting", "local_proxy_stopping", "proxy_starting", "proxy_stopping",
      "tunnel_installing", "tunnel_starting", "tunnel_stopping":
      return .pending
    default: return .unknown
    }
  }
  var proxy: Bool {
    phase == .connected && ["proxy_active", "tunnel_system_proxy_active"].contains(state)
  }
  var tunnel: Bool {
    phase == .connected && ["tunnel_active", "tunnel_system_proxy_active"].contains(state)
  }
  var status: String {
    switch phase {
    case .unknown: t("Unavailable")
    case .pending: t(state.hasSuffix("stopping") ? "Stopping…" : "Connecting…")
    case .approval: t("Needs approval")
    case .failed: t("Connection failed")
    case .off: t("Disconnected")
    case .connected: t(state == "local_proxy_active" ? "Local proxy" : "Connected")
    }
  }
  var target: String { snapshot.string("desired_mode") }
  var identity: String {
    "\(snapshot.number("generation") ?? -1)|\(snapshot.string("config_digest"))|\(state)"
  }
  var connections: [Record] { traffic.rows("connections") }
  var canRun: Bool {
    ready && !busy && !handoff && !restartRequired && (phase == .off || phase == .connected)
  }
  private var reloadAgain = false
  private var lifecycleRevision = 0

  let pasteboard: NSPasteboard

  init(defaults: UserDefaults, pasteboard: NSPasteboard = .general) {
    self.pasteboard = pasteboard
    self.defaults = defaults
    page = defaults.string(forKey: "page").flatMap(Page.init) ?? .general
    overview = defaults.object(forKey: "overview") as? Bool ?? true
    diagnostics = defaults.bool(forKey: "diagnostics")
    let lang = Locale.preferredLanguages.first ?? "en"
    setLocale(
      lang.hasPrefix("zh-Hant")
        ? "zh-Hant" : lang.hasPrefix("zh") ? "zh-Hans" : lang.hasPrefix("ja") ? "ja" : "en")
  }

  func setLocale(_ name: String) {
    guard ["en", "zh-Hans", "zh-Hant", "ja"].contains(name) else {
      issue = "Unknown language"
      return
    }
    locale = name
    do {
      guard let url = Bundle.main.url(forResource: name, withExtension: "json") else {
        throw DesktopError("Language catalog missing · " + name)
      }
      messages = try JSONDecoder().decode([String: String].self, from: Data(contentsOf: url))
    } catch { issue = error.localizedDescription }
  }
  func t(_ key: String) -> String { messages[key] ?? key }
  private static let pageKeys: [String: Page] = [
    "1": .general, "2": .proxies, "3": .profiles, "4": .logs, "5": .connections, "6": .settings,
  ]
  func allowsShortcut(_ key: String) -> Bool {
    guard !handoff, !restartRequired else { return false }
    if Self.pageKeys[key] != nil || key == "O" { return true }
    guard ready, !busy else { return false }
    switch key {
    case "p", "t": return canToggle(tun: key == "t")
    case "g", "r", "d": return phase == .connected && mode != nil
    case "s": return page == .settings && !loading && !settings.isEmpty
    default: return false
    }
  }

  func canToggle(tun: Bool) -> Bool {
    guard canRun else { return false }
    if tun ? tunnel : proxy { return true }
    let capabilities = engine.obj("capabilities")
    return capabilities.flag(tun ? "tunnel" : "system_proxy")
      && (!(tun ? proxy : tunnel) || capabilities.flag("tunnel_system_proxy"))
  }

  func performShortcut(_ key: String) {
    guard allowsShortcut(key) else { return }
    if let targetPage = Self.pageKeys[key] {
      navigate(targetPage)
      return
    }
    switch key {
    case "O":
      overview = true
      navigate(.general)
    case "p": run("set_system_proxy_enabled", ["enabled": !proxy])
    case "t": run("set_tun_enabled", ["enabled": !tunnel])
    case "s": run("write_settings_snapshot", ["settings": settings])
    case "g", "r", "d":
      run("set_proxy_mode", ["mode": key == "g" ? "global" : (key == "r" ? "rule" : "direct")])
    default: break
    }
  }
  func navigate(_ next: Page) {
    if next != page {
      detail = nil
      reveal = false
    }
    if next != .proxies { latencyTask?.cancel() }
    page = next
  }
  func haveStream(_ event: Record, _ expected: Record) -> Bool {
    !expected.isEmpty && NSDictionary(dictionary: event.obj("provenance")).isEqual(to: expected)
  }
  func event(_ name: String, _ data: Any) {
    let event = data as? Record ?? [:]
    switch name {
    case "locale": if let locale = data as? String { setLocale(locale) }
    case "cfw://page":
      if let value = data as? String, let page = Page(rawValue: value) { navigate(page) }
    case "cfw://connections-snapshot":
      if !paused && phase == .connected && haveStream(event, stream) {
        traffic = event.obj("payload")
        dateOfSample = Date()
        if let detail, !connections.contains(where: { $0.string("id") == detail }) {
          self.detail = nil
        }
      }
    case "cfw://log-lines":
      if !pauseLogs && haveStream(event, logStream) {
        lines.append(contentsOf: event.rows("payload"))
        if lines.count > 1500 { lines.removeFirst(lines.count - 1500) }
      }
    case "cfw://stream-error":
      if haveStream(event, stream) {
        stream = [:]
        clearTraffic()
        detail = nil
      } else if haveStream(event, logStream) {
        logStream = [:]
      } else {
        return
      }
      issue = event.obj("payload").label("message")
    case "cfw://routing-mode-changed":
      invalidateChecks()
      Task { await refresh() }
    case "cfw://update-progress":
      guard let version = preparingVersion, version == event.string("version") else { return }
      switch event.string("phase") {
      case "downloading":
        guard let bytes = event["downloaded"] as? UInt64 else {
          issue = t("Invalid service response")
          return
        }
        if let total = event["total"] as? UInt64, bytes <= total, total > 0 {
          let percent = Int(Double(bytes) * 100 / Double(total))
          updateProgress = t("Downloading update… {percent}%").replacingOccurrences(
            of: "{percent}", with: String(percent))
        } else if event["total"] is NSNull {
          updateProgress =
            t("Downloading update…") + " "
            + ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
        } else {
          issue = t("Invalid service response")
        }
      case "verifying": updateProgress = t("Verifying update…")
      default: issue = t("Invalid service response")
      }
    case "cfw://update-available":
      if event["available"] is Bool && stagedVersion == nil { update = event }
    case "cfw://shell-error": issue = event.label("message")
    case "cfw://subscription-updates", "cfw://engine-event", "cfw://engine-snapshot",
      "cfw://settings-changed",
      "cfw://profiles-changed", "cfw://proxy-selected":
      if name == "cfw://profiles-changed" || name == "cfw://subscription-updates" {
        latencyTask?.cancel()
      }
      if let error = event["message"] as? String { issue = error }
      if name == "cfw://engine-event" && event["snapshot"] != nil {
        invalidateChecks()
        clearTraffic()
        detail = nil
      }
      Task { await refresh() }
    default: break
    }
  }
  func clearTraffic() {
    traffic = [:]
    dateOfSample = nil
  }
  func connect() async {
    do {
      let boot = try await bridge.object("boot_payload")
      let challenge = try HandoffChallenge.parse(boot: boot)
      handoff = boot.flag("migration_handoff")
      if handoff {
        await readRetirement()
        guard retirement?.actionable == true || challenge == nil else {
          throw DesktopError(t("Legacy CFM maintenance state cannot be verified"))
        }
        pendingChallenge = challenge
      }
      ready = true
      await refresh()
      _ = try await bridge.invoke("report_dashboard_startup", ["code": "ready"])
      if !handoff {
        await reviewUpdate()
      }
    } catch { issue = error.localizedDescription }
  }
  func refresh() async {
    guard ready else { return }
    if loading {
      reloadAgain = true
      return
    }
    loading = true
    defer {
      loading = false
      if reloadAgain {
        reloadAgain = false
        Task { await self.refresh() }
      }
    }
    do {
      let oldIdentity = identity
      engine = try await bridge.object("engine_snapshot")
      if oldIdentity != identity {
        invalidateChecks()
        clearTraffic()
        detail = nil
        groups = []
        mode = nil
        delays = [:]
        stream = [:]
        logStream = [:]
      }
      if phase == .connected && !handoff {
        // A failed observer is not evidence that the authenticated core stopped.
        // Keep the independent observer, and retain the actual engine state.
        if stream.isEmpty && !paused {
          do { stream = try await bridge.object("start_connections_stream") } catch {
            clearTraffic()
            issue = error.localizedDescription
          }
        }
        if logStream.isEmpty && !pauseLogs {
          do { logStream = try await bridge.object("start_log_stream") } catch {
            issue = error.localizedDescription
          }
        }
      }
      if let reason = engine["unavailable_reason"] as? String { issue = reason }
      if let error = snapshot.obj("state")["error"] as? String { issue = error }
    } catch {
      engine = [:]
      clearTraffic()
      stream = [:]
      logStream = [:]
      groups = []
      mode = nil
      invalidateChecks()
      issue = error.localizedDescription
    }
    await readRetirement()
    do {
      preferences = try await bridge.object(
        "read_settings_snapshot", ["include_login_item_status": true])
      if let lang = preferences["resolved_locale"] as? String, locale != lang { setLocale(lang) }
    } catch { issue = error.localizedDescription }
    do { runtime = try await bridge.object("read_runtime_settings_snapshot") } catch {
      runtime = [:]
      issue = error.localizedDescription
    }
    do {
      let oldProfile = active?.string("id")
      let oldNode = node
      let loaded = try await bridge.object("profiles_snapshot")
      records = loaded.rows("profiles")
      invalid = loaded.rows("invalid_profiles")
      if oldProfile != active?.string("id") {
        groupTimeouts.removeAll()
        groupName = ""
        delays = [:]
        groups = []
        rules = []
        providers = [:]
        invalidateChecks()
      }
      if phase == .connected {
        let controller = try await bridge.object("controller_snapshot")
        groups = controller.obj("proxies").rows("groups")
        mode = controller.obj("config")["mode"] as? String
        for proxy in controller.obj("proxies").rows("proxies") {
          if let delay = proxy.rows("history").last?.number("delay"), delay > 0 {
            delays[proxy.string("name")] = String(Int(delay)) + " ms"
          }
        }
        if page == .rules { rules = try await bridge.object("rules_snapshot").rows("rules") }
      } else if phase == .off, let profile = active {
        try await loadSaved(profile.string("id"))
      }
      if oldNode != node { invalidateChecks() }
      if page == .providers {
        providers = try await bridge.object(
          "providers_snapshot", ["expected_profile_id": active?["id"] ?? NSNull()])
      }
    } catch { issue = error.localizedDescription }
  }

  func loadSaved(_ id: String) async throws {
    let text = try await bridge.object("read_profile_text", ["id": id])
    guard
      let doc = try JSONSerialization.jsonObject(with: Data(text.string("body").utf8)) as? Record
    else { throw DesktopError("Invalid profile document") }
    let digest = text.string("digest")
    if digest != savedDigest {
      latencyTask?.cancel()
      delays.removeAll()
      savedDigest = digest
    }
    rules = doc.obj("route").rows("rules")
    let selector = text.obj("app_selector")
    var result = doc.rows("outbounds").compactMap { row -> Record? in
      guard let options = row["outbounds"] as? [String] else { return nil }
      let name = row.string("tag")
      return [
        "name": name, "kind": row.string("type"), "options": options,
        "now": text.obj("proxy_selections")[name] ?? row["default"] ?? NSNull(),
      ]
    }
    if let members = selector["members"] as? [String] {
      let name = selector.string("tag")
      result.insert(
        [
          "name": name, "kind": "selector", "options": members,
          "now": text.obj("proxy_selections")[name] ?? selector["default"] ?? NSNull(),
        ], at: 0)
    }
    if result.isEmpty {
      result = [
        [
          "name": t("Configured nodes"), "kind": "readonly",
          "options": doc.rows("outbounds").map { $0.string("tag") },
        ]
      ]
    }
    groups = result
  }

  static func droppedProfiles(_ urls: [URL]) -> [URL] {
    urls.filter {
      $0.isFileURL
        && ["json", "yml", "yaml", "conf", "txt"].contains($0.pathExtension.lowercased())
    }
  }

  func importDroppedProfiles(_ urls: [URL]) -> Bool {
    guard ready, !busy, !handoff, !restartRequired else {
      issue = t("Service busy or unavailable")
      return false
    }
    let files = Self.droppedProfiles(urls)
    guard !files.isEmpty else {
      issue = t("Drag-drop requires a JSON, YAML, or node-link text profile")
      return false
    }
    busy = true
    navigate(.profiles)
    Task {
      defer { busy = false }
      do {
        for url in files {
          guard ready, !handoff, !restartRequired else {
            throw DesktopError(t("Service busy or unavailable"))
          }
          let scoped = url.startAccessingSecurityScopedResource()
          defer { if scoped { url.stopAccessingSecurityScopedResource() } }
          _ = try await bridge.invoke("import_profile_file", ["path": url.path, "activate": true])
        }
      } catch {
        issue = t("Drag-drop import failed: {error}").replacingOccurrences(
          of: "{error}", with: error.localizedDescription)
      }
      await refresh()
    }
    return true
  }

  // Only the dashboard's confirmed live mutations can request cleanup. The
  // original binding must still match the active stream in Rust at close time.
  func cleanupBinding(for command: String) -> Record? {
    guard command == "set_proxy_mode" || command == "select_proxy", canCleanUp(stream)
    else { return nil }
    return stream
  }

  func canCleanUp(_ expected: Record) -> Bool {
    breakOnProxyChange && !paused && !connections.isEmpty && expected["stream_id"] != nil
      && NSDictionary(dictionary: expected).isEqual(to: stream)
  }

  func run(_ command: String, _ args: Record = [:], receive: ((Any) -> Void)? = nil) {
    guard !busy else { return }
    busy = true
    let expected = cleanupBinding(for: command)
    Task {
      if command == "prepare_update_install" {
        preparingVersion = args["expected_version"] as? String
      }
      defer {
        busy = false
        preparingVersion = nil
        updateProgress = nil
      }
      do {
        let result = try await bridge.invoke(command, args)
        receive?(result)
        var failures: [String] = []
        if command == "select_proxy" || command == "set_proxy_mode" {
          guard let receipt = result as? Record, let changed = receipt["live_changed"] as? Bool else {
            throw DesktopError(t("Invalid service response"))
          }
          if let failure = receipt["save_error"] as? String { failures.append(failure) }
          if changed, let expected, canCleanUp(expected) {
            do {
              guard let cutoff = receipt["close_before_ns"] as? String else {
                throw DesktopError(t("Invalid service response"))
              }
              _ = try await bridge.invoke(
                "close_previous_connections", ["expected": expected, "before_ns": cutoff])
            } catch {
              failures.append(t("Close previous connections") + " · " + error.localizedDescription)
            }
          }
        }
        await refresh()
        if !failures.isEmpty { issue = failures.joined(separator: "\n") }
      } catch {
        issue = error.localizedDescription
        if handoff { await readRetirement() }
      }
    }
  }

  func toggleStream(log: Bool) {
    let wasPaused = log ? pauseLogs : paused
    let binding = log ? logStream : stream
    let suffix = log ? "log_stream" : "connections_stream"
    guard !busy else { return }
    busy = true
    Task {
      defer { busy = false }
      do {
        if !wasPaused && !binding.isEmpty {
          _ = try await bridge.invoke("stop_" + suffix, ["expected": binding])
        }
        if log {
          pauseLogs = !wasPaused
          logStream = [:]
        } else {
          paused = !wasPaused
          stream = [:]
          clearTraffic()
          detail = nil
        }
        await refresh()
      } catch { issue = error.localizedDescription }
    }
  }
  func applyUI(_ key: String, _ value: Any) {
    var next = settings
    next[key] = value
    run("write_settings_snapshot", ["settings": next])
  }
  func check(
    _ command: String = "connection_diagnostics", ip: String? = nil,
    result: ((Record) -> Void)? = nil
  ) {
    if let requestID {
      Task {
        do {
          _ = try await bridge.invoke("cancel_connection_diagnostics", ["request_id": requestID])
        } catch { issue = error.localizedDescription }
      }
      return
    }
    let id = UUID().uuidString
    requestID = id
    reveal = false
    if command == "connection_udp_check" {
      udpProbe = nil
      udpRevision = nil
    } else if command != "connection_diagnostics" {
      extraProbe = nil
      extraRevision = nil
    }
    var args: Record = ["request_id": id]
    if let ip { args["ip"] = ip }
    let version = lifecycleRevision
    Task {
      defer { requestID = nil }
      do {
        guard let first = try await bridge.invoke("connection_network_revision") as? UInt32,
          version == lifecycleRevision,
          [udpRevision, extraRevision, stale ? nil : reportRevision].compactMap({ $0 }).allSatisfy({
            $0 == first
          })
        else {
          invalidateChecks()
          throw DesktopError(t("Network changed"))
        }
        let data = try await bridge.object(command, args)
        let after = try await bridge.invoke("connection_network_revision") as? UInt32
        guard first == after, version == lifecycleRevision else {
          invalidateChecks()
          throw DesktopError(t("Network changed"))
        }
        if command == "connection_diagnostics" {
          report = data
          stale = false
          reportRevision = after
        } else if page == .connections && diagnostics {
          if command == "connection_udp_check" {
            udpProbe = data
            udpRevision = after
          } else {
            extraProbe = data
            extraRevision = after
          }
        }
        result?(data)
      } catch { issue = error.localizedDescription }
    }
  }
  func checkFreshness() async {
    if let dateOfSample, Date().timeIntervalSince(dateOfSample) > 3 {
      clearTraffic()
      detail = nil
    }
    guard let expected = udpRevision ?? extraRevision ?? (stale ? nil : reportRevision) else {
      return
    }
    do {
      if try await bridge.invoke("connection_network_revision") as? UInt32 != expected {
        invalidateChecks()
      }
    } catch {
      invalidateChecks()
      issue = error.localizedDescription
    }
  }
}
